//! Maven 2 Repository Layout handlers.
//!
//! Implements the path-based Maven repository layout for `mvn deploy` and
//! `mvn dependency:resolve`.
//!
//! Routes are mounted at `/maven/{repo_key}/...`:
//!   GET  /maven/{repo_key}      — Repository root probe (proxy/group → upstream root; hosted → 404)
//!   GET  /maven/{repo_key}/*path — Download artifact, metadata, or checksum
//!   PUT  /maven/{repo_key}/*path — Upload artifact (mvn deploy)

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Extension;
use axum::Router;
use bytes::Bytes;
use futures::FutureExt;
use moka::future::Cache as MokaCache;
use once_cell::sync::Lazy;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tracing::{info, warn};
use uuid::Uuid;

use crate::api::handlers::cache_headers;
use crate::api::handlers::error_helpers::{map_db_err, map_storage_err};
use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::middleware::auth::{require_auth_basic_scope, AuthExtension};
use crate::api::SharedState;
use crate::error::AppError;
use crate::formats::maven::{generate_metadata_xml, MavenCoordinates, MavenHandler};
use crate::models::repository::{RepositoryFormat, RepositoryType};
use crate::services::quarantine_service::HeldRows;

// TODO: Remaining format handlers (beyond maven, npm, pypi, cargo) still use
// plain-text error responses and should be migrated to AppError (#553).

/// Roll back a pre-write flat-key claim ([`claim_flat_key_for_write`]) when the
/// gated `storage.put` fails, so an aborted write leaves a foreign unattributed
/// key unattributed (#2586 / V3b). Best-effort: a release failure is logged but
/// never masks the original storage error the caller is about to return.
async fn release_flat_key_claim_best_effort(
    db: &PgPool,
    claim: crate::services::maven_flat_attribution::FlatKeyWriteClaim,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) {
    if let Err(e) = crate::services::maven_flat_attribution::release_flat_key_claim(
        db,
        claim,
        repository_id,
        storage_backend,
        storage_key,
    )
    .await
    {
        warn!(
            error = %e,
            storage_key = %storage_key,
            "failed to release flat-key write claim after a failed put; \
             a later write or the migration-163 backfill will reconcile it"
        );
    }
}

// ---------------------------------------------------------------------------
// Maven `maven-metadata.xml` generation cache (#2079)
// ---------------------------------------------------------------------------

const MAVEN_METADATA_CACHE_TTL: Duration = Duration::from_secs(60);
const MAVEN_METADATA_CACHE_CAPACITY: u64 = 10_000;

#[derive(Clone)]
struct MavenMetadataCacheEntry {
    /// Every version, those on hold included.
    versions: Vec<String>,
    /// The ones a hosted index leaves out for a hold.
    held: Vec<String>,
    last_updated_at: Option<chrono::DateTime<chrono::Utc>>,
}

type MavenMetadataCacheKey = (Uuid, String, String);

static MAVEN_METADATA_CACHE: Lazy<MokaCache<MavenMetadataCacheKey, Arc<MavenMetadataCacheEntry>>> =
    Lazy::new(|| {
        MokaCache::builder()
            .max_capacity(MAVEN_METADATA_CACHE_CAPACITY)
            .time_to_live(MAVEN_METADATA_CACHE_TTL)
            .build()
    });

/// Invalidate the cached `maven-metadata.xml` for one `(repo, group, artifact)`
/// tuple. Called whenever the version set for a GAV changes — i.e. on artifact
/// upload and delete — so a GET within the 60s TTL window immediately reflects
/// the new version list (and emits a fresh ETag) instead of serving a stale
/// aggregate. The TTL only bounds staleness for changes we don't observe
/// directly (e.g. bulk lifecycle sweeps).
pub async fn invalidate_maven_metadata_cache(repo_id: Uuid, group_id: &str, artifact_id: &str) {
    MAVEN_METADATA_CACHE
        .invalidate(&(repo_id, group_id.to_string(), artifact_id.to_string()))
        .await;
}

/// Drop this process's Maven caches for the `gas` (group, artifact) of
/// `repo_id` after a delete: the generation cache of each GA, the repository's
/// prefixes file, and the Virtual GA merges of every Virtual that reaches the
/// repository. Shared by the local delete paths and the cross-replica
/// listener (#6606). `virtual_ids` of `None` drops every Virtual merge.
pub async fn forget_maven_caches_after_delete(
    repo_id: Uuid,
    gas: &[(String, String)],
    virtual_ids: Option<&[Uuid]>,
) {
    for (group_id, artifact_id) in gas {
        invalidate_maven_metadata_cache(repo_id, group_id, artifact_id).await;
    }
    invalidate_maven_prefixes_cache(repo_id).await;
    forget_virtual_metadata_merges(virtual_ids);
}

/// Drop the Maven caches a delete of `gas` from `repo_id` made stale, on this
/// replica and on every other one (#6606). A publish calls it too (#6974). The generation and Virtual merge
/// caches live in each process, and a delete (REST, or a lifecycle sweep on
/// the replica holding the scheduler lease) used to clear them on the
/// handling replica only; the others kept listing the removed version for up
/// to the 60 s TTL.
pub async fn invalidate_maven_caches_after_delete(
    db: &sqlx::PgPool,
    repo_id: Uuid,
    gas: &[(String, String)],
) {
    if gas.is_empty() {
        return;
    }
    let virtual_ids = crate::services::age_gate_service::virtuals_reaching(db, repo_id).await;
    forget_maven_caches_after_delete(repo_id, gas, virtual_ids.as_deref()).await;
    crate::services::cache_invalidation::notify_maven_metadata_invalidated(
        db,
        repo_id,
        gas,
        virtual_ids,
    )
    .await;
}

/// Storage path (relative to the `maven/` format prefix) of the group/artifact
/// `maven-metadata.xml` for one GAV, e.g.
/// `com/example/my-lib/maven-metadata.xml`.
fn maven_metadata_object_path(group_id: &str, artifact_id: &str) -> String {
    format!(
        "{}/{}/maven-metadata.xml",
        group_id.replace('.', "/"),
        artifact_id
    )
}

/// Drop the *stored* `maven-metadata.xml` document (and its checksum sidecars)
/// for a `(repo, group, artifact)` GAV. The caller drops the in-memory caches
/// with [`invalidate_maven_caches_after_delete`] (#6606).
///
/// `mvn deploy` uploads a verbatim `maven-metadata.xml` alongside each artifact.
/// The download path generates the version index from the live rows and never
/// serves that copy (#6974), and a deleted version leaves it stale, still
/// listing the removed version (#2845), so the delete drops it.
///
/// Best-effort: a missing object or a storage error is ignored (the document may
/// never have been uploaded, e.g. some Gradle publish flows), and clearing it is
/// never allowed to fail the delete. Both the repo-scoped (#2624) and legacy flat
/// key candidates are removed so the fix holds under either
/// [`StorageKeyScheme`](crate::storage::StorageKeyScheme).
pub async fn clear_stored_maven_metadata(
    state: &SharedState,
    repo_id: Uuid,
    storage_backend: &str,
    storage_location: &crate::storage::StorageLocation,
    group_id: &str,
    artifact_id: &str,
) {
    let storage = match state.storage_for_repo(storage_location) {
        Ok(storage) => Some(storage),
        Err(e) => {
            warn!(error = %e, "clear_stored_maven_metadata: storage unavailable");
            None
        }
    };
    clear_stored_maven_metadata_in(
        storage.as_deref(),
        repo_id,
        storage_backend,
        group_id,
        artifact_id,
    )
    .await;
}

/// [`clear_stored_maven_metadata`] against an already-resolved storage
/// backend, for callers without a [`SharedState`] such as the lifecycle
/// sweep (#6469). `None` means the storage is unavailable.
///
/// This removes the stored documents only. The caller then drops the caches,
/// on this replica and the others, with [`invalidate_maven_caches_after_delete`]
/// (#6606); both delete paths do, after the documents are gone, so a read in
/// between cannot re-cache the removed version.
pub async fn clear_stored_maven_metadata_in(
    storage: Option<&dyn crate::storage::StorageBackend>,
    repo_id: Uuid,
    storage_backend: &str,
    group_id: &str,
    artifact_id: &str,
) {
    let Some(storage) = storage else {
        return;
    };
    let meta_path = maven_metadata_object_path(group_id, artifact_id);
    delete_stored_metadata_document(storage, repo_id, storage_backend, &meta_path).await;
}

/// Remove one stored `maven-metadata.xml` (relative to the `maven/` prefix)
/// and the checksum sidecars Maven stores beside it, under both the
/// repo-scoped (#2624) and the legacy flat key. Best-effort: a miss or a
/// storage error is logged at debug and otherwise ignored.
async fn delete_stored_metadata_document(
    storage: &dyn crate::storage::StorageBackend,
    repo_id: Uuid,
    storage_backend: &str,
    meta_path: &str,
) {
    let scheme = crate::storage::StorageKeyScheme::from_env();

    // Base keys: repo-scoped candidate (cloud RepoScoped) first, then legacy flat.
    let mut base_keys = Vec::with_capacity(2);
    if let Some(scoped) = scheme.scoped_read_key(storage_backend, "maven", repo_id, meta_path) {
        base_keys.push(scoped);
    }
    base_keys.push(format!("maven/{}", meta_path));

    // Remove the document itself plus the checksum sidecars Maven stores beside it.
    for base in &base_keys {
        for key in [
            base.clone(),
            format!("{}.md5", base),
            format!("{}.sha1", base),
            format!("{}.sha256", base),
            format!("{}.sha512", base),
        ] {
            if let Err(e) = storage.delete(&key).await {
                // A missing object is the common case (never uploaded); log at
                // debug so it doesn't look like a failure.
                tracing::debug!(error = %e, key = %key, "clear_stored_maven_metadata: delete miss");
            }
        }
    }
}

/// The version-level `maven-metadata.xml` path of a file deleted from a
/// `-SNAPSHOT` version directory
/// (`g/a/1.0-SNAPSHOT/a-1.0-20260101.120000-2.jar` ->
/// `g/a/1.0-SNAPSHOT/maven-metadata.xml`), or `None` when the file is not in
/// a `-SNAPSHOT` directory or is that metadata document itself.
fn snapshot_version_metadata_path(artifact_path: &str) -> Option<String> {
    let path = artifact_path.trim_start_matches('/');
    let (dir, filename) = path.rsplit_once('/')?;
    let version = dir.rsplit('/').next()?;
    if !version.ends_with("-SNAPSHOT") || filename.starts_with("maven-metadata.xml") {
        return None;
    }
    Some(format!("{dir}/maven-metadata.xml"))
}

/// Drop the stored version-level `…/<v>-SNAPSHOT/maven-metadata.xml` when a
/// file of that SNAPSHOT version is deleted (#5667), the version-level
/// counterpart of [`clear_stored_maven_metadata`] (#2845).
///
/// `mvn deploy` uploads that document verbatim, naming the newest
/// timestamp/build. The download path generates it from the live rows
/// (`collect_snapshot_entries`) instead (#6974), so the stale copy is only
/// dropped. Best-effort, like the artifact-level clear: it never fails the
/// delete.
pub async fn clear_stored_snapshot_version_metadata(
    state: &SharedState,
    repo_id: Uuid,
    storage_backend: &str,
    storage_location: &crate::storage::StorageLocation,
    artifact_path: &str,
) {
    if snapshot_version_metadata_path(artifact_path).is_none() {
        return;
    }
    let storage = match state.storage_for_repo(storage_location) {
        Ok(storage) => storage,
        Err(e) => {
            warn!(error = %e, "clear_stored_snapshot_version_metadata: storage unavailable");
            return;
        }
    };
    clear_stored_snapshot_version_metadata_in(
        storage.as_ref(),
        repo_id,
        storage_backend,
        artifact_path,
    )
    .await;
}

/// [`clear_stored_snapshot_version_metadata`] against an already-resolved
/// storage backend (#6469), for the lifecycle sweep.
pub async fn clear_stored_snapshot_version_metadata_in(
    storage: &dyn crate::storage::StorageBackend,
    repo_id: Uuid,
    storage_backend: &str,
    artifact_path: &str,
) {
    let Some(meta_path) = snapshot_version_metadata_path(artifact_path) else {
        return;
    };
    delete_stored_metadata_document(storage, repo_id, storage_backend, &meta_path).await;
}

/// The version-level `maven-metadata.xml` a deleted file's SNAPSHOT
/// directory holds, as [`clear_stored_snapshot_version_metadata_in`] would
/// clear it, so a sweep that removes many builds of one SNAPSHOT clears its
/// document once (#6469).
pub fn snapshot_version_metadata_dir_key(artifact_path: &str) -> Option<String> {
    snapshot_version_metadata_path(artifact_path)
}

// ---------------------------------------------------------------------------
// Virtual-repo GA-level metadata merge cache (#2302)
// ---------------------------------------------------------------------------
//
// A GET of `maven-metadata.xml` on a *virtual* repository fans out across every
// member (proxying upstream metadata and generating local metadata) then merges
// the version sets. That fan-out is the expensive part of a Maven resolve; for a
// multi-thousand-dependency build the same GA tuple is requested repeatedly in a
// short window. This LRU memoizes the merged result so those repeats skip the
// member iteration entirely.
//
// KNOWN GAP: invalidation is TTL-only (60 s). Unlike the #2079 per-GAV cache
// above, this merge cache is NOT actively invalidated when a member repo
// receives an upload — a freshly published version can therefore be masked for
// up to the TTL. This is acceptable under Maven's own release semantics (release
// coordinates are immutable and clients already tolerate metadata propagation
// delay), so the bounded staleness is the intended trade-off rather than active
// cross-member invalidation.
//
// Age-gate review decisions and policy writes are the exception (#6345): they
// change which versions a gated Remote member lists, so they drop the merges of
// every Virtual that reaches that member, on every replica
// (`forget_virtual_metadata_merges`).
const VIRTUAL_MAVEN_METADATA_CACHE_CAPACITY: u64 = 4_000;
const VIRTUAL_MAVEN_METADATA_CACHE_TTL: Duration = Duration::from_secs(60);

type VirtualMetadataCacheKey = (Uuid, String, String);

static VIRTUAL_MAVEN_METADATA_CACHE: Lazy<MokaCache<VirtualMetadataCacheKey, Option<Bytes>>> =
    Lazy::new(|| {
        MokaCache::builder()
            .max_capacity(VIRTUAL_MAVEN_METADATA_CACHE_CAPACITY)
            .time_to_live(VIRTUAL_MAVEN_METADATA_CACHE_TTL)
            .support_invalidation_closures()
            .build()
    });

/// Bumped by every [`forget_virtual_metadata_merges`] (#6345). A merge reads
/// the members' gate state while it fans out, so one that started before a
/// review decision can finish after the decision dropped the cache. It notes
/// the epoch before the fan-out and drops its own entry again if the epoch
/// moved, so it cannot put the pre-decision document back for the TTL.
static VIRTUAL_MAVEN_METADATA_EPOCH: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn virtual_metadata_epoch() -> u64 {
    VIRTUAL_MAVEN_METADATA_EPOCH.load(std::sync::atomic::Ordering::SeqCst)
}

/// Keep a finished Virtual GA merge, unless a gate decision landed since
/// `epoch` was read before its fan-out (#6345). Re-checked after the insert:
/// a decision before the re-check is caught here, one after it bumped the
/// epoch only after the insert, so its invalidation already covers the entry.
async fn keep_virtual_metadata_merge(
    key: VirtualMetadataCacheKey,
    merged: Option<Bytes>,
    epoch: u64,
) {
    VIRTUAL_MAVEN_METADATA_CACHE
        .insert(key.clone(), merged)
        .await;
    if virtual_metadata_epoch() != epoch {
        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&key).await;
    }
}

/// Move the merge epoch, so no merge whose fan-out is in flight is kept
/// (#6345). Synchronous: a review decision calls it before its next await,
/// ahead of the targeted drop in [`forget_virtual_metadata_merges`].
pub fn begin_virtual_metadata_invalidation() {
    VIRTUAL_MAVEN_METADATA_EPOCH.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// Drop the cached Virtual GA merges of `virtual_ids`, or every cached merge
/// when `None` (the reaching Virtuals could not be listed). Called on each
/// age-gate policy write and review decision for a member, locally and on
/// every other replica through the cache-invalidation channel (#6345).
pub fn forget_virtual_metadata_merges(virtual_ids: Option<&[Uuid]>) {
    // Bump first: a merge that inserts after this point sees the new epoch
    // and drops its entry; one that inserted before it is matched below.
    begin_virtual_metadata_invalidation();
    match virtual_ids {
        None => {
            metrics::counter!("ak_maven_virtual_metadata_merge_flushes_total").increment(1);
            tracing::debug!("dropping every Virtual Maven metadata merge");
            VIRTUAL_MAVEN_METADATA_CACHE.invalidate_all();
        }
        Some([]) => {}
        Some(ids) => {
            let ids: std::collections::HashSet<Uuid> = ids.iter().copied().collect();
            // Only fails when the cache was built without closure support.
            let _ = VIRTUAL_MAVEN_METADATA_CACHE
                .invalidate_entries_if(move |key, _| ids.contains(&key.0));
        }
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Root probe: `/:repo_key/*path` (axum 0.7 wildcard) does NOT match
        // when the path segment after the repo key is empty — i.e. a request
        // for exactly `GET /maven/<repo>/`.  We register the bare key route so
        // proxy and group repos can forward that root probe to their upstream.
        // See download_root for details.  The trailing-slash variant is listed
        // separately because axum treats `/x` and `/x/` as distinct routes.
        .route("/:repo_key", get(download_root))
        .route("/:repo_key/", get(download_root))
        .route("/:repo_key/*path", get(download).put(upload))
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------
/// Resolve the repository for a Maven request, consulting the shared
/// in-process repo cache first (#3778). `repo_visibility_middleware`
/// populates the cache before handlers run, so a warm request resolves with
/// zero DB round-trips instead of re-selecting static repository metadata on
/// every GET — with a remote PostgreSQL, that lookup was a measurable slice
/// of every cached artifact's latency.
///
/// The cached entry carries the full enforcement surface (`promotion_only`,
/// `age_gate_*`, `curation_*`), so a cache-served [`RepoInfo`] is the same
/// snapshot the DB lookup would have produced; writes to those columns evict
/// the entry via the migration-239 trigger, with the 60-second TTL as the
/// fallback bound. A cache miss falls back to the DB lookup. The fallback
/// deliberately does NOT populate the cache: it only runs when the
/// middleware was bypassed (tests), and `resolve_repo_by_key` does not
/// select `is_public` — a handler-populated entry without it would be a
/// visibility-gate lie the next middleware pass might trust.
async fn resolve_maven_repo(
    db: &PgPool,
    repo_key: &str,
    repo_cache: &crate::api::RepoCache,
) -> Result<RepoInfo, Response> {
    {
        let cache = repo_cache.read().await;
        if let Some((entry, at)) = cache.get(repo_key) {
            if at.elapsed().as_secs() < crate::api::REPO_CACHE_TTL_SECS {
                let fmt_lower = entry.format.to_lowercase();
                if fmt_lower != "maven" && fmt_lower != "gradle" {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!(
                            "Repository '{}' is not a Maven repository (format: {})",
                            repo_key, entry.format
                        ),
                    )
                        .into_response());
                }
                return Ok(RepoInfo {
                    id: entry.id,
                    key: repo_key.to_string(),
                    storage_path: entry.storage_path.clone(),
                    storage_backend: entry.storage_backend.clone(),
                    repo_type: entry.repo_type.clone(),
                    format: entry.format.clone(),
                    upstream_url: entry.upstream_url.clone(),
                    promotion_only: entry.promotion_only,
                    age_gate_enabled: entry.age_gate_enabled,
                    age_gate_min_age_days: entry.age_gate_min_age_days,
                    age_gate_mode: entry.age_gate_mode.clone(),
                    curation_enabled: entry.curation_enabled,
                    curation_default_action: entry.curation_default_action.clone(),
                });
            }
        }
    }
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["maven", "gradle"], "a Maven").await
}

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

/// Escape SQL LIKE metacharacters in a user-supplied literal so it can be
/// safely concatenated into a LIKE pattern.
///
/// The returned string is intended to be used with an `ESCAPE '\'` clause.
/// Three characters are escaped: the escape character `\` itself (must come
/// first so we do not double-escape escapes we just inserted), the
/// zero-or-more wildcard `%`, and the single-character wildcard `_`.
///
/// Without this, user-controlled segments in artifact paths could inject LIKE
/// wildcards and cause queries to match unrelated artifact rows in the same
/// repository (wrong artifact served, information disclosure).
///
/// Visibility is `pub` (not `pub(crate)`) so that the
/// `tests/security_regression_tests.rs` integration test can reach this
/// helper from outside the crate to verify GHSA-7f39-724h-cccm and
/// GHSA-cxcr-cmqm-6rrw remain fixed.
pub fn escape_like_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

/// Given a `-SNAPSHOT` artifact path, build a SQL LIKE pattern that matches
/// the corresponding timestamp-resolved filename stored in the database.
///
/// Example: `com/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar`
///       -> `com/example/lib/1.0-SNAPSHOT/lib-1.0-%.jar`
///
/// User-supplied LIKE metacharacters (`%`, `_`, `\`) in the path are escaped
/// so they match literally; only the `%` introduced by this function in place
/// of `-SNAPSHOT` is treated as a wildcard. Callers MUST pair the returned
/// pattern with an `ESCAPE '\'` clause in the SQL query.
///
/// Returns `None` if the path does not contain a `-SNAPSHOT` filename segment.
///
/// Visibility is `pub` (not `pub(crate)`) so the
/// `tests/security_regression_tests.rs` integration test can verify the
/// composed wildcard-escape behavior from outside the crate.
pub fn snapshot_like_pattern(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if parts.len() < 2 {
        return None;
    }
    let filename = parts[parts.len() - 1];
    let version_dir = parts[parts.len() - 2];

    // Only applies when the version directory is a SNAPSHOT version
    if !version_dir.ends_with("-SNAPSHOT") {
        return None;
    }

    // The base version is taken from the request directory and is itself
    // user-controlled, so it must be LIKE-escaped before being interpolated.
    // The `-SNAPSHOT` suffix and the `-%` we introduce ourselves are trusted
    // literals (the `%` is the one and only intentional wildcard).
    let base_version = version_dir.strip_suffix("-SNAPSHOT").unwrap();
    let snapshot_token = format!("{}-SNAPSHOT", base_version);

    if !filename.contains(&snapshot_token) {
        return None;
    }

    // Build the escaped pieces of the resulting pattern. We split on the
    // (un-escaped) snapshot_token first, escape each surrounding fragment of
    // user input, then join with the trusted `-%` wildcard substitute.
    let escaped_base_version = escape_like_literal(base_version);
    let escaped_filename_segments: Vec<String> = filename
        .split(&snapshot_token)
        .map(escape_like_literal)
        .collect();
    let timestamp_wildcard_escaped = format!("{}-%", escaped_base_version);
    let resolved_filename = escaped_filename_segments.join(&timestamp_wildcard_escaped);

    // Every directory segment is also user-controlled and must be escaped.
    let dir = parts[..parts.len() - 1]
        .iter()
        .map(|seg| escape_like_literal(seg))
        .collect::<Vec<_>>()
        .join("/");
    Some(format!("{}/{}", dir, resolved_filename))
}

/// Look up the latest timestamped artifact path a `-SNAPSHOT` alias names.
/// A SQL LIKE prefilter narrows the candidates to the version directory, and
/// [`snapshot_alias_build`] then keeps only the files that are exactly the
/// alias's `<artifact>-<base>-<timestamp>-<build><tail>` (#5664).
async fn resolve_snapshot_artifact(
    db: &PgPool,
    repo_id: uuid::Uuid,
    snapshot_path: &str,
) -> Option<ResolvedSnapshot> {
    fetch_snapshot_artifact(db, repo_id, snapshot_path)
        .await
        .ok()
        .flatten()
}

/// The `(timestamp, build number)` of `candidate` when it is a timestamped
/// build of the `-SNAPSHOT` alias `alias`, else `None` (#5664).
///
/// `alias` is `<dir>/<base>-SNAPSHOT/<prefix><base>-SNAPSHOT<tail>`, where
/// `<tail>` carries the classifier and extension (`.jar`, `-sources.jar`,
/// `.jar.asc`, ...). `candidate` matches only when it sits in the same
/// directory and is exactly `<prefix><base>-<YYYYMMDD.HHMMSS>-<N><tail>`.
/// The old `<prefix><base>-%<tail>` LIKE pattern alone also matched
/// `<prefix><base>-<ts>-<N>-sources.jar` for the main jar's alias, so the
/// newest classifier file was served under the main jar's name.
fn snapshot_alias_build(alias: &str, candidate: &str) -> Option<(String, u32)> {
    let alias = alias.trim_start_matches('/');
    let candidate = candidate.trim_start_matches('/');
    let (dir, filename) = alias.rsplit_once('/')?;
    let (cand_dir, cand_filename) = candidate.rsplit_once('/')?;
    if dir != cand_dir {
        return None;
    }
    let mut dir_segments = dir.rsplit('/');
    let version_dir = dir_segments.next()?;
    let artifact_id = dir_segments.next()?;
    let base_version = version_dir.strip_suffix("-SNAPSHOT")?;
    // The filename is `<artifactId>-<version><tail>`, with the artifactId
    // taken from the directory. Splitting on the first `<version>` in the
    // filename mis-split an artifactId that itself contains it (#5678).
    let prefix = format!("{artifact_id}-");
    let tail = filename.strip_prefix(&prefix)?.strip_prefix(version_dir)?;
    let rest = cand_filename
        .strip_prefix(prefix.as_str())?
        .strip_prefix(base_version)?
        .strip_prefix('-')?;
    let rest = rest.strip_suffix(tail)?;
    let (ts, build) = rest.split_once('-')?;
    let ts_ok = ts.len() == 15
        && ts.bytes().enumerate().all(|(i, b)| {
            if i == 8 {
                b == b'.'
            } else {
                b.is_ascii_digit()
            }
        });
    if !ts_ok || build.is_empty() || !build.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((ts.to_string(), build.parse().ok()?))
}

/// [`resolve_snapshot_artifact`] that reports a failed query as an error
/// instead of `None`. A caller that gates on the resolved row (the checksum
/// gate, #4288 item 2) must not read a database fault as "no artifact here",
/// or the path would be served without that row's gate.
async fn fetch_snapshot_artifact(
    db: &PgPool,
    repo_id: uuid::Uuid,
    snapshot_path: &str,
) -> Result<Option<ResolvedSnapshot>, sqlx::Error> {
    let Some(pattern) = snapshot_like_pattern(snapshot_path) else {
        return Ok(None);
    };

    // Use runtime sqlx::query (not the query! macro) to avoid needing an
    // offline cache entry.
    //
    // `pattern` is built by `snapshot_like_pattern`, which escapes any LIKE
    // metacharacters (`%`, `_`, `\`) coming from user input so only the
    // intentional `%` in place of `-SNAPSHOT` acts as a wildcard. The
    // `ESCAPE '\'` clause makes that contract explicit to PostgreSQL.
    //
    // The pattern is only a prefilter: its `%` also spans a classifier
    // (`-sources`, `-javadoc`), so each candidate is checked against the
    // alias with `snapshot_alias_build` and the newest BUILD wins, not the
    // newest row (#5664).
    let rows = sqlx::query(
        r#"
        SELECT id, storage_key, checksum_sha256, path, size_bytes
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND path LIKE $2 ESCAPE '\'
        ORDER BY created_at DESC
        "#,
    )
    .bind(repo_id)
    .bind(&pattern)
    .fetch_all(db)
    .await?;

    use sqlx::Row;
    let mut best: Option<((String, u32), ResolvedSnapshot)> = None;
    for row in rows {
        let path: String = row.get("path");
        let Some(build) = snapshot_alias_build(snapshot_path, &path) else {
            continue;
        };
        // Rows arrive newest first, so a strictly greater build replaces the
        // pick and a tie keeps the newest row.
        if best.as_ref().is_some_and(|(b, _)| *b >= build) {
            continue;
        }
        best = Some((
            build,
            ResolvedSnapshot {
                id: row.get("id"),
                storage_key: row.get("storage_key"),
                checksum_sha256: row.get("checksum_sha256"),
                path,
                size_bytes: row.get("size_bytes"),
            },
        ));
    }
    Ok(best.map(|(_, resolved)| resolved))
}

struct ResolvedSnapshot {
    id: uuid::Uuid,
    storage_key: String,
    checksum_sha256: String,
    path: String,
    size_bytes: i64,
}

/// Collect all stored timestamped SNAPSHOT files in a specific version directory
/// for a given member repository. Returns the parsed `SnapshotEntry`s ready to
/// feed into [`generate_snapshot_metadata_xml`].
async fn collect_snapshot_entries(
    db: &PgPool,
    repo_id: uuid::Uuid,
    group_id: &str,
    artifact_id: &str,
    version: &str,
) -> Result<Vec<SnapshotEntry>, sqlx::Error> {
    // Build the directory path: com/example/my-lib/1.0-SNAPSHOT/
    // group_id, artifact_id and version are all derived from the user's
    // request path, so each segment must be LIKE-escaped before we append the
    // trailing `%` directory wildcard. Without escaping, an attacker could
    // inject `%` or `_` (e.g., a `version` of `1.0-SNAPSHOT_evil`) to enumerate
    // unrelated artifacts in the same repository.
    let group_path = escape_like_literal(&group_id.replace('.', "/"));
    let dir_prefix = format!(
        "{}/{}/{}/",
        group_path,
        escape_like_literal(artifact_id),
        escape_like_literal(version)
    );
    let like_pattern = format!("{}%", dir_prefix);

    // Fetch every artifact under that version directory. We do NOT restrict the
    // filename to timestamp-bearing forms here; the extractor below ignores any
    // filenames that don't match the expected pattern.
    let rows = sqlx::query(
        r#"
        SELECT path
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND path LIKE $2 ESCAPE '\'
        "#,
    )
    .bind(repo_id)
    .bind(&like_pattern)
    .fetch_all(db)
    .await?;

    use sqlx::Row;
    let base_version = match version.strip_suffix("-SNAPSHOT") {
        Some(v) => v,
        None => return Ok(Vec::new()),
    };

    let mut entries: Vec<SnapshotEntry> = Vec::new();
    for row in rows {
        let path: String = row.get("path");
        // Only files directly inside the version directory contribute.
        let filename = match path.rsplit('/').next() {
            Some(f) => f,
            None => continue,
        };
        if let Some(info) = extract_snapshot_info_from_filename(filename, artifact_id, base_version)
        {
            entries.push(SnapshotEntry {
                classifier: info.classifier,
                extension: info.extension,
                timestamp: info.timestamp,
                build_number: info.build_number,
            });
        }
    }
    Ok(entries)
}

fn checksum_suffix(ct: ChecksumType) -> &'static str {
    match ct {
        ChecksumType::Md5 => "md5",
        ChecksumType::Sha1 => "sha1",
        ChecksumType::Sha256 => "sha256",
        ChecksumType::Sha512 => "sha512",
    }
}

/// Maven-specific fallback for [`proxy_helpers::local_fetch_by_path`] that
/// resolves a `-SNAPSHOT` filename alias to the latest timestamped artifact.
///
/// Returns the same shape as `local_fetch_by_path` so it can be dropped into
/// the `resolve_virtual_download` callback.
async fn maven_local_fetch_snapshot(
    db: &PgPool,
    state: &SharedState,
    repo_id: uuid::Uuid,
    location: &crate::storage::StorageLocation,
    path: &str,
) -> Result<proxy_helpers::StreamingFetchResult, Response> {
    if !path.contains("-SNAPSHOT") {
        return Err((StatusCode::NOT_FOUND, "Artifact not found").into_response());
    }

    let resolved = resolve_snapshot_artifact(db, repo_id, path)
        .await
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Artifact not found").into_response())?;

    // #4286: the alias resolves to a real artifact row, so it gets that row's
    // full download gate (quarantine AND scan policy), the same one
    // `local_fetch_by_path` applies to an exact-path hit. Without it a blocked
    // or quarantined timestamped SNAPSHOT was served through a virtual repo.
    crate::services::quarantine_service::check_artifact_download(db, resolved.id)
        .await
        .map_err(|e| e.into_response())?;

    let storage = state.storage_for_repo_or_500(location)?;
    let stream = storage
        .get_stream(&resolved.storage_key)
        .await
        .map_err(map_storage_err)?;
    // #4989: verified like the exact-path member serve (`local_fetch_by_path`).
    let stream = crate::storage::verify::verify_stored_body(
        stream,
        &resolved.checksum_sha256,
        &resolved.path,
        resolved.size_bytes,
        || resolved.path.clone(),
    )
    .await?;

    let ct = content_type_for_path(path).to_string();
    Ok(proxy_helpers::StreamingFetchResult {
        commit_sha: None,
        content_encoding: None,
        body: stream,
        content_type: Some(ct),
        content_length: None,
        // Local snapshot artifact resolved: surface its id so a virtual
        // maven-snapshot member download is recorded exactly once (#2260).
        artifact_id: Some(resolved.id),
        etag: None,
        last_modified: None,
        stale_since: None,
    })
}

// ---------------------------------------------------------------------------
// Pure (non-async) helper functions for testability
// ---------------------------------------------------------------------------

/// Determine if a Maven path is for artifact-level metadata (groupId/artifactId level).
/// Returns (groupId, artifactId) if the path ends with maven-metadata.xml AND the
/// segment before it is an artifactId (not a version).
///
/// Version-level metadata (groupId/artifactId/version/maven-metadata.xml) returns None
/// so the caller can serve it from storage instead of generating it dynamically.
fn parse_metadata_path(path: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    // Minimum: groupSegment/artifactId/maven-metadata.xml
    if parts.len() < 3 {
        return None;
    }
    let filename = parts[parts.len() - 1];
    if filename != "maven-metadata.xml" {
        return None;
    }
    let candidate = parts[parts.len() - 2];
    // If the segment before maven-metadata.xml looks like a version, this is
    // version-level metadata (e.g. .../1.0.0-SNAPSHOT/maven-metadata.xml).
    // Return None so the download handler serves it from storage.
    if looks_like_maven_version(candidate) {
        return None;
    }
    let artifact_id = candidate.to_string();
    let group_id = parts[..parts.len() - 2].join(".");
    Some((group_id, artifact_id))
}

/// Heuristic: Maven versions start with a digit (1.0.0, 2.0-rc1, 3.12.0-SNAPSHOT).
/// Artifact IDs practically never start with a digit.
fn looks_like_maven_version(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_digit())
}

/// Parse a SNAPSHOT version-level metadata path and return (groupId, artifactId, version).
///
/// Example: `com/example/my-lib/1.0-SNAPSHOT/maven-metadata.xml`
///       -> `Some(("com.example", "my-lib", "1.0-SNAPSHOT"))`
///
/// Returns `None` for non-SNAPSHOT version paths and for artifact-level metadata paths.
fn parse_snapshot_metadata_path(path: &str) -> Option<(String, String, String)> {
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    // Minimum: groupSegment/artifactId/version/maven-metadata.xml
    if parts.len() < 4 {
        return None;
    }
    if parts[parts.len() - 1] != "maven-metadata.xml" {
        return None;
    }
    let version = parts[parts.len() - 2];
    if !version.ends_with("-SNAPSHOT") {
        return None;
    }
    let artifact_id = parts[parts.len() - 3].to_string();
    let group_id = parts[..parts.len() - 3].join(".");
    Some((group_id, artifact_id, version.to_string()))
}

/// Information extracted from a timestamped SNAPSHOT filename.
///
/// Example: filename `mylib-1.0-20260101.120000-3-sources.jar`
///   with base version `1.0` ->
/// `SnapshotFileInfo { timestamp: "20260101.120000", build_number: 3,
///                     classifier: Some("sources"), extension: "jar" }`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotFileInfo {
    timestamp: String,
    build_number: u32,
    classifier: Option<String>,
    extension: String,
}

/// Parse a timestamped SNAPSHOT filename to extract its snapshot components.
///
/// The expected form is `{artifactId}-{baseVersion}-{YYYYMMDD.HHMMSS}-{N}[-{classifier}].{extension}`.
/// Returns `None` if the filename does not match this pattern.
fn extract_snapshot_info_from_filename(
    filename: &str,
    artifact_id: &str,
    base_version: &str,
) -> Option<SnapshotFileInfo> {
    // Strip the extension (handle common compound extensions like tar.gz).
    let (stem, extension) = if let Some(stem) = filename.strip_suffix(".tar.gz") {
        (stem, "tar.gz".to_string())
    } else {
        let dot = filename.rfind('.')?;
        (&filename[..dot], filename[dot + 1..].to_string())
    };

    // Strip the `{artifactId}-{baseVersion}-` prefix.
    let prefix = format!("{}-{}-", artifact_id, base_version);
    let rest = stem.strip_prefix(&prefix)?;

    // Now rest is `{YYYYMMDD.HHMMSS}-{N}` or `{YYYYMMDD.HHMMSS}-{N}-{classifier}`.
    // Find the timestamp segment: must contain exactly one '.' and be 15 chars (8.6).
    let mut segments = rest.splitn(3, '-');
    let ts = segments.next()?;
    let build_str = segments.next()?;
    let classifier = segments.next().map(|s| s.to_string());

    // Validate the timestamp looks like YYYYMMDD.HHMMSS.
    if ts.len() != 15 || ts.as_bytes().get(8) != Some(&b'.') {
        return None;
    }
    if !ts.bytes().enumerate().all(|(i, b)| {
        if i == 8 {
            b == b'.'
        } else {
            b.is_ascii_digit()
        }
    }) {
        return None;
    }

    let build_number: u32 = build_str.parse().ok()?;

    Some(SnapshotFileInfo {
        timestamp: ts.to_string(),
        build_number,
        classifier,
        extension,
    })
}

/// A resolved snapshot file descriptor used when building snapshot metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotEntry {
    /// Classifier, if any (e.g. "sources", "javadoc").
    classifier: Option<String>,
    /// Extension without the leading dot (e.g. "jar", "pom", "tar.gz").
    extension: String,
    /// Timestamp string in `YYYYMMDD.HHMMSS` form.
    timestamp: String,
    /// Build number for the snapshot.
    build_number: u32,
}

/// Build the `value` field for a snapshotVersion entry: `{baseVersion}-{timestamp}-{N}`.
fn snapshot_version_value(base_version: &str, entry: &SnapshotEntry) -> String {
    format!(
        "{}-{}-{}",
        base_version, entry.timestamp, entry.build_number
    )
}

/// Parse `<snapshotVersion>` elements out of a SNAPSHOT maven-metadata.xml.
///
/// The parser is intentionally lightweight (string-splitting) to match the
/// style of [`parse_metadata_versions`] elsewhere in the code base.
fn parse_snapshot_versions_xml(xml: &str) -> Vec<SnapshotEntry> {
    let mut out = Vec::new();
    let snapshot_versions_block = match xml
        .split("<snapshotVersions>")
        .nth(1)
        .and_then(|s| s.split("</snapshotVersions>").next())
    {
        Some(block) => block,
        None => return out,
    };

    for segment in snapshot_versions_block.split("<snapshotVersion>").skip(1) {
        let item = match segment.split("</snapshotVersion>").next() {
            Some(i) => i,
            None => continue,
        };
        let extension = item
            .split("<extension>")
            .nth(1)
            .and_then(|s| s.split("</extension>").next())
            .map(|s| s.trim().to_string());
        let value = item
            .split("<value>")
            .nth(1)
            .and_then(|s| s.split("</value>").next())
            .map(|s| s.trim().to_string());
        let classifier = item
            .split("<classifier>")
            .nth(1)
            .and_then(|s| s.split("</classifier>").next())
            .map(|s| s.trim().to_string());

        let (Some(ext), Some(val)) = (extension, value) else {
            continue;
        };

        // Value is `{baseVersion}-{timestamp}-{buildNumber}`. The timestamp is
        // a 15-char `YYYYMMDD.HHMMSS` segment. The base version itself may
        // contain dots (`1.0`, `1.2.3`), so we must scan for a timestamp-
        // shaped segment bounded by `-` on both sides rather than anchoring
        // on the first `.`.
        let bytes = val.as_bytes();
        let mut parsed: Option<(String, u32)> = None;
        for ts_start in 0..val.len().saturating_sub(15) {
            // Must be preceded by `-` (timestamp follows the base version).
            if ts_start == 0 || bytes[ts_start - 1] != b'-' {
                continue;
            }
            let ts_end = ts_start + 15;
            if ts_end >= val.len() {
                break;
            }
            // Must be YYYYMMDD.HHMMSS then `-`.
            if bytes[ts_end] != b'-' {
                continue;
            }
            let ts = &val[ts_start..ts_end];
            let shape_ok = ts.bytes().enumerate().all(|(i, b)| {
                if i == 8 {
                    b == b'.'
                } else {
                    b.is_ascii_digit()
                }
            });
            if !shape_ok {
                continue;
            }
            let Ok(build_number) = val[ts_end + 1..].parse::<u32>() else {
                continue;
            };
            parsed = Some((ts.to_string(), build_number));
            break;
        }
        let Some((timestamp, build_number)) = parsed else {
            continue;
        };

        out.push(SnapshotEntry {
            classifier,
            extension: ext,
            timestamp,
            build_number,
        });
    }
    out
}

/// Generate `maven-metadata.xml` for a SNAPSHOT version folder.
///
/// `version` is the `-SNAPSHOT` alias (e.g. `1.0-SNAPSHOT`). `entries` is the set
/// of (classifier, extension, timestamp, buildNumber) triples found for this folder
/// across one or more member repos. Only the latest timestamp/buildNumber wins
/// inside the top-level `<snapshot>` block; all entries are listed under
/// `<snapshotVersions>`.
fn generate_snapshot_metadata_xml(
    group_id: &str,
    artifact_id: &str,
    version: &str,
    entries: &[SnapshotEntry],
) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let base_version = version.strip_suffix("-SNAPSHOT")?;

    // Pick the latest (timestamp, buildNumber) for the top-level snapshot block.
    // Ordering is lexicographic on timestamp then numeric on build_number.
    let latest = entries
        .iter()
        .max_by(|a, b| {
            a.timestamp
                .cmp(&b.timestamp)
                .then(a.build_number.cmp(&b.build_number))
        })
        .unwrap();

    // Deduplicate entries: keep the latest (timestamp, buildNumber) per
    // (classifier, extension) key. Same logical file may appear in multiple
    // member repos; the most recent wins.
    let mut dedup: std::collections::BTreeMap<(Option<String>, String), SnapshotEntry> =
        std::collections::BTreeMap::new();
    for e in entries {
        let key = (e.classifier.clone(), e.extension.clone());
        dedup
            .entry(key)
            .and_modify(|existing| {
                if (e.timestamp.as_str(), e.build_number)
                    > (existing.timestamp.as_str(), existing.build_number)
                {
                    *existing = e.clone();
                }
            })
            .or_insert_with(|| e.clone());
    }

    let last_updated = latest.timestamp.replace('.', "");

    let mut snapshot_versions = String::new();
    for entry in dedup.values() {
        let value = snapshot_version_value(base_version, entry);
        let classifier_line = match &entry.classifier {
            Some(c) => format!("        <classifier>{}</classifier>\n", c),
            None => String::new(),
        };
        let updated = entry.timestamp.replace('.', "");
        snapshot_versions.push_str(&format!(
            "      <snapshotVersion>\n\
{classifier_line}        <extension>{ext}</extension>\n        <value>{value}</value>\n        <updated>{updated}</updated>\n      </snapshotVersion>\n",
            ext = entry.extension,
            value = value,
            updated = updated,
            classifier_line = classifier_line,
        ));
    }

    Some(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>{group_id}</groupId>
  <artifactId>{artifact_id}</artifactId>
  <version>{version}</version>
  <versioning>
    <snapshot>
      <timestamp>{timestamp}</timestamp>
      <buildNumber>{build_number}</buildNumber>
    </snapshot>
    <lastUpdated>{last_updated}</lastUpdated>
    <snapshotVersions>
{snapshot_versions}    </snapshotVersions>
  </versioning>
</metadata>
"#,
        group_id = group_id,
        artifact_id = artifact_id,
        version = version,
        timestamp = latest.timestamp,
        build_number = latest.build_number,
        last_updated = last_updated,
        snapshot_versions = snapshot_versions,
    ))
}

/// Check if a path is a checksum request. Returns the base path and checksum type.
fn parse_checksum_path(path: &str) -> Option<(&str, ChecksumType)> {
    if let Some(base) = path.strip_suffix(".sha512") {
        Some((base, ChecksumType::Sha512))
    } else if let Some(base) = path.strip_suffix(".sha256") {
        Some((base, ChecksumType::Sha256))
    } else if let Some(base) = path.strip_suffix(".sha1") {
        Some((base, ChecksumType::Sha1))
    } else if let Some(base) = path.strip_suffix(".md5") {
        Some((base, ChecksumType::Md5))
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy)]
enum ChecksumType {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

/// Whether a hosted Maven `path` is stored WITHOUT an artifact row: checksum
/// sidecars and `maven-metadata.xml` are row-less puts (see `upload`). The
/// storage reindex (#1570) must never register these as artifacts.
pub(crate) fn is_rowless_maven_path(path: &str) -> bool {
    parse_checksum_path(path).is_some() || MavenHandler::is_metadata(path)
}

pub(crate) fn content_type_for_path(path: &str) -> &'static str {
    if path.ends_with(".pom") || path.ends_with(".xml") {
        "text/xml"
    } else if path.ends_with(".jar") || path.ends_with(".war") || path.ends_with(".ear") {
        "application/java-archive"
    } else if path.ends_with(".asc") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

// ---------------------------------------------------------------------------
// .sha1 sidecar verification for proxied package assets (GHSA-qxv7-p3mq-88fv)
// ---------------------------------------------------------------------------

/// Parse a Maven `.sha1` sidecar body into the digest the proxy-cache commit
/// gate compares against. Sidecars are either the bare hex digest or the
/// two-field `<hex>  <filename>` (`md5sum`-style) form; only the first
/// whitespace-separated token is considered, and only when it is bare
/// lowercase SHA-1 hex — a value in any other shape is not treated as
/// authoritative, the same provenance rule
/// `proxy_helpers::normalize_expected_sha256` applies.
fn parse_maven_sha1_sidecar(
    body: &[u8],
) -> Option<crate::services::proxy_service::CacheCommitDigest> {
    use crate::services::proxy_service::CacheCommitDigest;

    let text = std::str::from_utf8(body).ok()?;
    let token = text.split_whitespace().next()?;
    if token.len() == 40
        && token
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Some(CacheCommitDigest::Sha1Hex(token.to_string()));
    }
    None
}

/// Whether a proxied Maven path is subject to `.sha1` sidecar gating — the
/// synchronous half of [`resolve_maven_sha1_sidecar`]'s skip rules, extracted
/// so `serve_artifact` can decide up front (without any fetch) between the
/// digest-gated and ungated streaming arms (#3982).
///
/// Only RELEASE-versioned package assets are gated. Checksum/signature
/// sidecars and `maven-metadata.xml` are excluded by the catalog's own skip
/// rules (`maven_proxy_package_name`), and `-SNAPSHOT` assets are mutable —
/// a racing re-deploy would pin a stale sidecar and refuse to cache a
/// legitimate body.
fn maven_sha1_sidecar_gate_applies(path: &str) -> bool {
    if crate::services::proxy_service::maven_proxy_package_name(path).is_none() {
        return false;
    }
    match crate::formats::maven::MavenHandler::parse_coordinates(path) {
        Ok(coords) => !coords.version.ends_with("-SNAPSHOT"),
        Err(_) => false,
    }
}

/// Resolve the upstream `.sha1` sidecar for a proxied Maven package asset so
/// the streamed download can gate its proxy-cache commit on it —
/// serve-but-don't-cache on a mismatch, mirroring Cargo's #2929 `cksum` gate
/// (GHSA-qxv7-p3mq-88fv). Maven clients fetch `.sha1` files as independent
/// downloads and verify them locally; before this, nothing cross-checked the
/// sidecar server-side, so a `.jar`/`.pom` whose bytes disagreed with its
/// sidecar was committed to the cache and served warm from then on.
///
/// Gating applies only where [`maven_sha1_sidecar_gate_applies`] holds. The
/// sidecar fetch rides the proxy cache (a Maven/Gradle client requests the
/// sidecar anyway, so it is usually warm or negative-cached), and any
/// failure — absent, unparseable, upstream error — returns `None`: the
/// download proceeds unverified, exactly as before.
async fn resolve_maven_sha1_sidecar(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    path: &str,
) -> Option<crate::services::proxy_service::CacheCommitDigest> {
    if !maven_sha1_sidecar_gate_applies(path) {
        return None;
    }
    let (content, _ct, _budget_permit) = proxy_helpers::proxy_fetch_capped_budgeted(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &format!("{}.sha1", path),
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        RepositoryFormat::Maven,
    )
    .await
    .ok()?;
    parse_maven_sha1_sidecar(&content)
}

/// [`resolve_maven_sha1_sidecar`] as the deferred commit digest of a streamed
/// fill (#3982): it resolves alongside the body, and a warm hit never polls it.
fn deferred_maven_sha1(
    proxy: &Arc<crate::services::proxy_service::ProxyService>,
    repo_id: Uuid,
    repo_key: &str,
    upstream_url: &str,
    path: &str,
) -> crate::services::proxy_service::DeferredCommitDigest {
    let proxy = Arc::clone(proxy);
    let repo_key = repo_key.to_string();
    let upstream_url = upstream_url.to_string();
    let path = path.to_string();
    async move { resolve_maven_sha1_sidecar(&proxy, repo_id, &repo_key, &upstream_url, &path).await }
        .boxed()
        .shared()
}

/// The commit digest each Remote member's fill of `path` is gated on when a
/// Virtual streams it: the member's own upstream `.sha1`, as
/// [`maven_remote_stream`] gates a direct pull. A member's cache entry is
/// shared by both routes, so both have to apply the check before writing it.
/// `None` for another format, a path the check does not cover, and a member
/// with no upstream.
pub(crate) fn maven_member_commit_digest(
    proxy: Option<&Arc<crate::services::proxy_service::ProxyService>>,
    path: &str,
) -> impl Fn(&crate::models::repository::Repository) -> Option<proxy_helpers::MemberCommitDigest>
       + Send
       + Sync {
    let proxy = proxy
        .filter(|_| maven_sha1_sidecar_gate_applies(path))
        .cloned();
    let path = path.to_string();
    move |member: &crate::models::repository::Repository| {
        if member.format.handler_key() != "maven" {
            return None;
        }
        let digest = deferred_maven_sha1(
            proxy.as_ref()?,
            member.id,
            &member.key,
            member.upstream_url.as_deref()?,
            &path,
        );
        Some((
            crate::services::proxy_service::CommitDigestAlgorithm::Sha1,
            digest,
        ))
    }
}

/// Stream one proxied Maven file from a Remote repository's upstream through
/// the proxy cache (the unscanned serve; the caller records the download).
///
/// #895: large bodies stream; `content_type_for_path` gives `.pom` ->
/// `text/xml`, `.jar` -> `application/java-archive` when upstream omits
/// Content-Type (closes review N2).
///
/// GHSA-qxv7-p3mq-88fv: when the upstream's `.sha1` sidecar for a package
/// asset resolves, the proxy-cache commit is gated on it — a body whose SHA-1
/// disagrees with the sidecar is streamed to the client (which verifies it)
/// but never cached. No sidecar -> the unverified fetch, exactly as before.
///
/// #3982: the sidecar resolution is DEFERRED, not awaited before the content
/// fetch starts. The two used to run as sequential proxy-cache round-trips on
/// EVERY GET — on network-attached storage (NFS) that roughly doubled
/// warm-cache latency. The digest is only needed by the final
/// verify-and-commit step, so the content fetch starts immediately: a warm
/// hit never resolves the sidecar at all (one round-trip total) and a cold
/// miss overlaps the sidecar with the body stream, deciding the cache commit
/// on both results exactly as before.
///
/// #3459: the Maven format is carried so a released coordinate caches
/// immutably (`proxy_fetch_streaming` would synthesize a `Generic`
/// repository, which has no classifier arm). `Maven` also classifies a
/// `gradle`-format repository correctly — both share
/// `cache_classifier::classify_maven`.
pub(crate) async fn maven_remote_stream(
    proxy: &Arc<crate::services::proxy_service::ProxyService>,
    repo_id: Uuid,
    repo_key: &str,
    upstream_url: &str,
    path: &str,
    is_head: bool,
) -> Result<Response, Response> {
    if maven_sha1_sidecar_gate_applies(path) {
        let digest = deferred_maven_sha1(proxy, repo_id, repo_key, upstream_url, path);
        let gated_repo = proxy_helpers::build_remote_repo_with_format(
            repo_id,
            repo_key,
            upstream_url,
            RepositoryFormat::Maven,
        );
        // #5343: a HEAD's cache miss is answered from an upstream HEAD, not a
        // body download its dropped body would leave uncached. The sidecar
        // digest still rides along for the fall-back GET of an upstream that
        // refuses HEAD. `Either` keeps the GET arm's future inline.
        let algorithm = crate::services::proxy_service::CommitDigestAlgorithm::Sha1;
        let content = if is_head {
            futures::future::Either::Left(proxy.head_artifact_streaming_with_cache_path(
                &gated_repo,
                path,
                path,
                Some(
                    crate::services::proxy_service::ExpectedCommitDigest::Deferred {
                        algorithm,
                        digest,
                    },
                ),
            ))
        } else {
            futures::future::Either::Right(
                proxy.fetch_artifact_streaming_with_cache_path_gated_deferred_digest(
                    &gated_repo,
                    path,
                    path,
                    algorithm,
                    digest,
                ),
            )
        };
        // #4573: the cached `.sha1` is read alongside the content open, not
        // after it (the #3982/#4289 rule), and from the cache only.
        //
        // #6069: both reach the Remote's origin gate; inside this memo the
        // sidecar read reuses the content fetch's pass instead of looking the
        // Remote up and loading its policies again. The scope is this pair
        // only: the sidecar decides nothing but the checksum header on a body
        // the content fetch's own gate already decided. Boxed: the pair's
        // future would otherwise sit inline in this handler's, which is already
        // near the layout depth the proxy fetch boxes against.
        let pair = Box::pin(async {
            tokio::join!(
                content,
                maven_remote_sha1(proxy, repo_id, repo_key, upstream_url, path, is_head),
            )
        });
        // GET only: a HEAD's fall-back GET and its cold `.sha1` fetch contact
        // the upstream and commit to the cache, so a HEAD evaluates every time.
        let (result, sha1) = if is_head {
            pair.await
        } else {
            crate::services::proxy_service::ProxyService::with_origin_gate_memo(pair).await
        };
        let result = result.map_err(IntoResponse::into_response)?;
        let mut response = proxy_helpers::build_streaming_response_with_disposition(
            result,
            content_type_for_path(path),
            None,
        )
        .map_err(|e| {
            AppError::Internal(format!("failed to build response: {}", e)).into_response()
        })?;
        if response.status() == StatusCode::OK {
            insert_maven_checksum_headers(response.headers_mut(), sha1.as_deref(), None);
        }
        return Ok(response);
    }
    proxy_helpers::proxy_fetch_streaming_with_format(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        path,
        content_type_for_path(path),
        RepositoryFormat::Maven,
        is_head,
    )
    .await
}

// ---------------------------------------------------------------------------
// #4100: scan-on-proxy for Maven-layout package archives (Maven, Gradle, sbt)
// ---------------------------------------------------------------------------

/// The `groupId:artifactId:version` a proxied JVM archive is requested as,
/// derived from the REQUEST path (never from upstream bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JvmArchiveCoordinate {
    pub group_id: String,
    pub artifact_id: String,
    /// The coordinate's version directory. For a SNAPSHOT this is the base
    /// `1.0-SNAPSHOT` even when the file is a timestamped
    /// `lib-1.0-20260101.120000-1.jar`, which is also what the archive's own
    /// `pom.properties` declares.
    pub version: String,
}

/// Whether a proxied file name is a known NON-package file the scan-on-proxy
/// gate lets through unscanned (#4100). This is an allowlist on purpose:
/// with scan-on-proxy on, EVERY other Maven/sbt proxy request is scanned,
/// including unknown extensions and odd suffixes, so a spelling nobody
/// thought of fails toward the gate rather than around it. Matched
/// case-insensitively on the cache-normalized path's final segment:
///
/// * `.pom`, `.xml` (`maven-metadata*.xml`, `ivy*.xml`), Gradle `.module`,
///   checksum sidecars (`.sha1`, `.sha256`, `.sha512`, `.md5`) and
///   signatures (`.asc`, `.sig`, so also `.jar.asc`) are metadata. A POM's
///   `<dependencies>` name OTHER components, each graded when its own
///   archive is pulled; grading them against the POM would block the wrong
///   file.
/// * `-sources.jar` / `-javadoc.jar` carry no bytecode and no dependency
///   metadata, so there is nothing to grade and an empty catalog would read
///   as inconclusive. Caveat: the skip trusts the classifier in the NAME.
///   Build tools never put a `sources`/`javadoc` artifact on a classpath, so
///   bytes served under that name are not executed by an ordinary build, but
///   they are not graded either.
pub(crate) fn is_unscanned_jvm_companion(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    [
        ".pom",
        ".xml",
        ".module",
        ".sha1",
        ".sha256",
        ".sha512",
        ".md5",
        ".asc",
        ".sig",
        "-sources.jar",
        "-javadoc.jar",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix))
}

/// Whether a proxied file name is a JVM archive whose identity can be read
/// from its own `pom.properties` (#4100): `.jar`, `.war` or `.ear`, any
/// letter case. Only these get a coordinate (an identity pin). Every other
/// scanned file (`.aar`, `.hpi`/`.jpi`, `.nbm`, `.jmod`, `.rar`, `.zip`,
/// native bundles, unknown extensions) is scanned with NO pin, so a format
/// that is not a ZIP is not withheld as "unreadable". Known gap: the scan
/// workspace does not unpack `.aar`'s inner `classes.jar` (or the other
/// archive types above), so their engine catalog is whatever syft reads from
/// the raw file.
pub(crate) fn is_jvm_archive_name(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    [".jar", ".war", ".ear"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// The `(groupId:artifactId, version)` a Maven download is curated as, both
/// from the cache-normalized path (#4365 item 6), so every spelling the proxy
/// cache serves as one entry is curated as one package. `None` for metadata,
/// checksums and paths that name no coordinate.
fn maven_curation_target(path: &str) -> Option<(String, Option<String>)> {
    let pkg = crate::services::proxy_service::maven_proxy_package_name(path)?;
    let version =
        MavenHandler::parse_coordinates(crate::services::proxy_service::normalize_cache_path(path))
            .ok()
            .map(|c| c.version);
    Some((pkg, version))
}

/// The `members` of a Virtual whose own curation rules allow the file at
/// `path` (GHSA-hm87-38mh-69vr). A checksum or signature follows the file it
/// describes, so it comes from a member that may serve that file. A path that
/// names no coordinate keeps every member.
async fn maven_curation_members(
    state: &SharedState,
    members: Vec<crate::models::repository::Repository>,
    path: &str,
) -> Result<Vec<crate::models::repository::Repository>, Response> {
    let path = crate::services::proxy_service::normalize_cache_path(path);
    let file = parse_checksum_path(path).map_or(path, |(base, _)| base);
    let file = file.strip_suffix(".asc").unwrap_or(file);
    let Some((package, version)) = maven_curation_target(file) else {
        return Ok(members);
    };
    proxy_helpers::curation_allowed_members(&state.db, members, &package, version.as_deref())
        .await
        .map_err(|block| block.into_rest_response())
}

// ---------------------------------------------------------------------------
// Publish-age gate (#4702)
// ---------------------------------------------------------------------------
//
// A Remote's age gate (`PUT /api/v1/repositories/{key}/age-gate`) applies to
// every file of a version (and its checksum and signature sidecars) and to
// the GA-level `maven-metadata.xml` version list; a Virtual applies the gate
// of the Remote member a file or listing comes from. The format-specific
// pieces (which path names which version, the POM `Last-Modified` publish
// time, the metadata rewrite) live in `services::age_gate_maven`; the policy,
// the review queue and the 451 refusal are the shared seam every gated format
// uses (`proxy_helpers::enforce_age_gate`). Hosted members are never gated.

/// Largest POM the gate reads to date a version. A POM is a few KiB; the cap
/// only bounds the shared metadata budget a listing's probes reserve.
const MAVEN_AGE_GATE_POM_MAX_BYTES: usize = 2 * 1024 * 1024;

/// The cheap, struct-derived age-gate inputs of a virtual member. The
/// `Repository` model carries no mode; Maven supports both, so the mode does
/// not change applicability, and the authoritative policy is re-read by id
/// ([`maven_gate_policy`]) before anything is decided.
fn maven_member_gate_inputs(
    member: &crate::models::repository::Repository,
) -> crate::services::age_gate_service::AgeGateRepoParams {
    crate::services::age_gate_service::AgeGateRepoParams::from_parts(
        member.id,
        member.key.clone(),
        member.repo_type.clone(),
        member.format.clone(),
        member.age_gate_enabled,
        member.age_gate_min_age_days,
        crate::services::age_gate_service::AgeGateMode::default(),
        member.upstream_url.clone(),
    )
}

/// The authoritative age-gate policy of a repository whose cached inputs say
/// the gate applies; `None` when it does not. Policy is enforcement input, so
/// it is read from the database by id rather than trusted from a cached or
/// defaulted struct (#2264); a failed read fails the request.
async fn maven_gate_policy(
    state: &SharedState,
    inputs: crate::services::age_gate_service::AgeGateRepoParams,
) -> Result<Option<crate::services::age_gate_service::AgeGateRepoParams>, Response> {
    use crate::services::age_gate_service::AgeGateService;
    if !AgeGateService::is_applicable(&inputs) {
        return Ok(None);
    }
    let params = crate::services::age_gate_service::resolve_repo_params(&state.db, inputs.id)
        .await
        .map_err(|e| e.into_response())?;
    Ok(AgeGateService::gating_requested(&params).then_some(params))
}

/// Where a gated Remote's bytes come from.
struct MavenGateUpstream<'a> {
    proxy: &'a crate::services::proxy_service::ProxyService,
    repo_key: &'a str,
    upstream_url: &'a str,
}

/// What the upstream said about a version's POM when the gate dated it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MavenPomLookup {
    /// The POM exists (memo, proxy cache entry, or a successful read).
    Found,
    /// The upstream answered 404 or 410: it has no such version.
    Missing,
    /// The upstream could not be read (5xx, timeout, refusal).
    Unreachable,
}

/// A version's upstream publish time and what the upstream said about it:
/// the upstream `Last-Modified` of the version's POM
/// (`services::age_gate_maven`). Read, in order, from the in-process memo,
/// from the proxy cache entry when the POM is already cached (no upstream
/// contact), else from a direct upstream read of the POM that is not cached
/// (the gate must not commit a withheld version's files). A failed read is no
/// evidence, never an admission: the gate then withholds the version.
async fn maven_pom_publish_time(
    upstream: &MavenGateUpstream<'_>,
    repo_id: Uuid,
    target: &crate::services::age_gate_maven::MavenGateTarget,
) -> (Option<chrono::DateTime<chrono::Utc>>, MavenPomLookup) {
    use crate::services::age_gate_maven as gate;
    if let Some(known) = gate::memo_publish_time(repo_id, upstream.upstream_url, target).await {
        return (Some(known), MavenPomLookup::Found);
    }
    let pom = target.pom_path();
    let cached = upstream
        .proxy
        .get_cache_metadata(upstream.repo_key, &pom)
        .await
        .ok()
        .flatten()
        .filter(|meta| meta.negative_cached_until.is_none())
        .and_then(|meta| meta.last_modified)
        .and_then(|lm| gate::parse_last_modified(&lm));
    let (published, lookup) = match cached {
        Some(published) => (Some(published), MavenPomLookup::Found),
        None => {
            let remote = proxy_helpers::build_remote_repo_with_format(
                repo_id,
                upstream.repo_key,
                upstream.upstream_url,
                RepositoryFormat::Maven,
            );
            match upstream
                .proxy
                .fetch_upstream_direct_dated(&remote, &pom, MAVEN_AGE_GATE_POM_MAX_BYTES)
                .await
            {
                Ok((_, last_modified)) => (
                    last_modified.and_then(|lm| gate::parse_last_modified(&lm)),
                    MavenPomLookup::Found,
                ),
                Err(AppError::NotFound(_)) => (None, MavenPomLookup::Missing),
                Err(_) => (None, MavenPomLookup::Unreachable),
            }
        }
    };
    if let Some(published) = published {
        gate::remember_publish_time(repo_id, upstream.upstream_url, target, published).await;
    }
    (published, lookup)
}

/// Apply a gated Remote's age gate to one version: `Ok(())` serves, `Err`
/// is the shared seam's answer (451 `age_gate_blocked`, or a fail-closed
/// 5xx). Maven has no last-known-good substitution: a client asked for one
/// version's file, and another version's bytes under that name would be a
/// different artifact, so a block is always the 451 (as Go does).
async fn enforce_maven_age_gate(
    state: &SharedState,
    params: &crate::services::age_gate_service::AgeGateRepoParams,
    upstream: &MavenGateUpstream<'_>,
    target: &crate::services::age_gate_maven::MavenGateTarget,
) -> Result<(), Response> {
    use crate::services::age_gate_service::AgeGateService;
    let svc = state.age_gate_service.as_deref();
    let (published, lookup) = maven_pom_publish_time(upstream, params.id, target).await;
    let exists = lookup == MavenPomLookup::Found;
    let basis = match svc {
        Some(svc) => svc
            .download_basis(params, &target.package, &target.version, published, exists)
            .await
            .map_err(|e| e.into_response())?,
        None => published,
    };
    // Undated because the upstream has no such version: the ordinary miss,
    // with no review to record (nothing is served either way). A resolver
    // that walks several repositories moves on to the next one on a 404,
    // and an anonymous probe for random versions creates no review rows.
    // Undated because the upstream could not be read: fail closed with the
    // retryable 503, not a 451 and a review for a version nobody has seen.
    // A threshold of 0 needs no date, so neither applies there (#5151).
    if basis.is_none()
        && AgeGateService::gating_requested(params)
        && params.age_gate_min_age_days > 0
    {
        match lookup {
            MavenPomLookup::Missing => {
                return Err(AppError::NotFound("File not found".to_string()).into_response());
            }
            MavenPomLookup::Unreachable => {
                return Err(proxy_helpers::age_gate_unavailable_response(
                    &params.key,
                    &target.package,
                ));
            }
            MavenPomLookup::Found => {}
        }
    }
    let blocked =
        proxy_helpers::enforce_age_gate(svc, params, &target.package, &target.version, basis)
            .await?;
    match blocked {
        None => Ok(()),
        Some(blocked) => Err(blocked.blocked_response(
            &target.package,
            &target.version,
            params.age_gate_min_age_days,
        )),
    }
}

/// The age gate of a Remote repository for a request `path` (#4702): a no-op
/// for hosted and virtual repositories, paths that name no gated version, and
/// repositories without the gate.
async fn maven_remote_age_gate(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    path: &str,
) -> Result<(), Response> {
    if repo.repo_type != RepositoryType::Remote {
        return Ok(());
    }
    let Some(target) = crate::services::age_gate_maven::gate_target(path) else {
        return Ok(());
    };
    let Some(params) = maven_gate_policy(state, proxy_helpers::age_gate_params(repo)).await? else {
        return Ok(());
    };
    let (Some(upstream_url), Some(proxy)) =
        (repo.upstream_url.as_deref(), state.proxy_service.as_deref())
    else {
        return Err(proxy_helpers::age_gate_unavailable_response(
            repo_key,
            &target.package,
        ));
    };
    let upstream = MavenGateUpstream {
        proxy,
        repo_key,
        upstream_url,
    };
    enforce_maven_age_gate(state, &params, &upstream, &target).await
}

/// The age gate of one Virtual member for `path`. `Ok(None)` when the member
/// may serve it (hosted, no gate, or the version is old enough),
/// `Ok(Some(resp))` when the member does not serve it: its gate withholds the
/// version (451), its upstream has no such version (404) or could not be read
/// to date it (503). `Err` when the gate could not be evaluated (fail
/// closed).
async fn maven_member_age_gate(
    state: &SharedState,
    member: &crate::models::repository::Repository,
    path: &str,
) -> Result<Option<Response>, Response> {
    if member.repo_type != RepositoryType::Remote {
        return Ok(None);
    }
    let Some(target) = crate::services::age_gate_maven::gate_target(path) else {
        return Ok(None);
    };
    let Some(params) = maven_gate_policy(state, maven_member_gate_inputs(member)).await? else {
        return Ok(None);
    };
    let (Some(upstream_url), Some(proxy)) = (
        member.upstream_url.as_deref(),
        state.proxy_service.as_deref(),
    ) else {
        return Err(proxy_helpers::age_gate_unavailable_response(
            &member.key,
            &target.package,
        ));
    };
    let upstream = MavenGateUpstream {
        proxy,
        repo_key: &member.key,
        upstream_url,
    };
    match enforce_maven_age_gate(state, &params, &upstream, &target).await {
        Ok(()) => Ok(None),
        Err(resp)
            if matches!(
                resp.status(),
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
                    | StatusCode::NOT_FOUND
                    | StatusCode::SERVICE_UNAVAILABLE
            ) =>
        {
            Ok(Some(resp))
        }
        Err(resp) => Err(resp),
    }
}

/// This format's decision for a generic route's path, read by the same
/// [`crate::services::age_gate_maven::gate_target`] this route gates with. `None` when
/// it names no gated version: `maven-metadata.xml`, which this route filters, a path
/// that is no coordinate, or a `-SNAPSHOT`.
pub(crate) async fn generic_route_age_gate(
    state: &SharedState,
    repo: &crate::models::repository::Repository,
    path: &str,
    as_virtual_member: bool,
) -> Option<Result<proxy_helpers::AgeGateOutcome<()>, Response>> {
    use proxy_helpers::AgeGateOutcome;
    crate::services::age_gate_maven::gate_target(path)?;
    Some(match maven_member_age_gate(state, repo, path).await {
        Ok(None) => Ok(AgeGateOutcome::Allowed),
        Ok(Some(resp)) if as_virtual_member && resp.status() == StatusCode::NOT_FOUND => {
            Ok(AgeGateOutcome::NotHosted)
        }
        Ok(Some(resp)) | Err(resp) => Err(resp),
    })
}

/// This format's curation decision for a generic route's path, by the same
/// [`maven_curation_target`] this route uses. A path that names no package passes, as
/// it does on this route.
pub(crate) async fn generic_route_curation(
    state: &SharedState,
    repo: &crate::models::repository::Repository,
    path: &str,
) -> Option<Result<(), Response>> {
    let Some((package, version)) = maven_curation_target(path) else {
        return Some(Ok(()));
    };
    let info = proxy_helpers::repo_info_from_member(repo);
    Some(proxy_helpers::enforce_curation(&state.db, &info, &package, version.as_deref()).await)
}

/// Keep the most telling refusal of a Virtual's gated members: a 451 (some
/// member withholds the version) over a 503 (some member could not date it)
/// over a 404 (some member's upstream has no such version).
fn keep_maven_age_refusal(current: &mut Option<Response>, new: Response) {
    let rank = |status: StatusCode| match status {
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS => 2,
        StatusCode::SERVICE_UNAVAILABLE => 1,
        _ => 0,
    };
    match current {
        Some(kept) if rank(kept.status()) >= rank(new.status()) => {}
        _ => *current = Some(new),
    }
}

/// Drop the Remote members whose age gate withholds `path`'s version, so the
/// virtual walk never serves it from them (#4702). Returns the members that
/// may serve it and the first refusal, which the caller answers with when no
/// remaining member has the file: the client sees the same 451 a direct pull
/// from that Remote gets, not a 404.
async fn maven_virtual_age_gate_members(
    state: &SharedState,
    members: Vec<crate::models::repository::Repository>,
    path: &str,
) -> Result<(Vec<crate::models::repository::Repository>, Option<Response>), Response> {
    if crate::services::age_gate_maven::gate_target(path).is_none() {
        return Ok((members, None));
    }
    let mut kept = Vec::with_capacity(members.len());
    let mut refusal = None;
    for member in members {
        match maven_member_age_gate(state, &member, path).await? {
            None => kept.push(member),
            Some(resp) => keep_maven_age_refusal(&mut refusal, resp),
        }
    }
    Ok((kept, refusal))
}

/// A virtual walk's answer once age-gated members were dropped: a miss
/// becomes the gate's 451.
fn maven_virtual_age_gate_answer(
    result: Result<Response, Response>,
    refusal: Option<Response>,
) -> Result<Response, Response> {
    match (result, refusal) {
        // #5504: a walk that answers 503 because a member could not answer
        // yields to the age refusal as a 404 does, as on the checksum route.
        (Err(resp), Some(refusal))
            if resp.status() == StatusCode::NOT_FOUND
                || proxy_helpers::is_member_unavailable_response(&resp) =>
        {
            Err(refusal)
        }
        (result, _) => result,
    }
}

/// The gate's retryable refusal for a GA-level document it cannot filter
/// (#6382). Serving the upstream bytes here would let a lenient client see
/// versions whose downloads the gate withholds; the fixed `reason` values keep
/// the warning's label cardinality bounded.
fn unfilterable_gated_metadata_response(
    repo_key: &str,
    package: &str,
    reason: &'static str,
) -> Response {
    tracing::warn!(
        repository = %repo_key,
        package = %package,
        reason = reason,
        "age-gated Maven metadata could not be filtered; refusing the listing"
    );
    proxy_helpers::age_gate_unavailable_response(repo_key, package)
}

/// Whether a metadata document carries a version index the gate must filter.
/// Group-level plugin-prefix metadata has neither block, so its missing GAV
/// ids are not an unparseable version list (#6411).
fn metadata_declares_versions(xml: &str) -> bool {
    xml.contains("<versioning") || xml.contains("<versions")
}

/// Rewrite a gated listing, or refuse it when the rewrite cannot be produced.
/// `None` means the document parsed for dating but the rewriter could not
/// reproduce it (or a decision named a version it does not list): the gate
/// cannot vouch for the unfiltered bytes, so they are never served (#6382).
fn rewrite_gated_listing(
    xml: &str,
    blocked: &std::collections::HashSet<String>,
    repo_key: &str,
    package: &str,
) -> Result<Bytes, Response> {
    match crate::services::age_gate_maven::filter_metadata_versions(xml, blocked) {
        Some(filtered) => Ok(Bytes::from(filtered)),
        None => Err(unfilterable_gated_metadata_response(
            repo_key,
            package,
            "rewrite_failed",
        )),
    }
}

/// Withhold versions younger than a gated Remote's minimum age from a GA-level
/// `maven-metadata.xml` (#4702), so `LATEST`, `RELEASE` and version ranges
/// never resolve to a version whose download would be refused. Returns the
/// bytes unchanged when nothing is withheld (the checksum then still matches
/// the upstream's). The `.sha1` (and the other digests) of the metadata are
/// computed from what this returns. A gated version index that cannot be
/// decoded, parsed or rewritten is refused with the gate's retryable 503
/// (#6382): a lenient client seeing those unfiltered bytes could select a
/// version whose download the gate withholds. A document with no version
/// index, such as group-level plugin-prefix metadata, is served unchanged
/// (#6411). A pass that leaves versions undated (see
/// below) is memoized for [`crate::services::age_gate_maven::LISTING_MEMO_TTL`]
/// and reused by the next calls for the same upstream document, so the body
/// and its checksum sidecars come from the same filtered bytes (#6284)
/// instead of a second pass dating more versions. The memo is per backend
/// process: replicas each run their own passes.
///
/// Dating: `first_seen` uses this server's observations (the listing is the
/// existence evidence, as for npm and PyPI). `upstream_publish_time` reads
/// each version's POM `Last-Modified`, except when the document's
/// `lastUpdated` (the last deploy of any version) is itself older than the
/// minimum age, which dates every listed version at once. Undated versions
/// past [`crate::services::age_gate_maven::LISTING_MAX_POM_PROBES`] are
/// withheld from this listing; downloads decide each version on its own POM.
///
/// `probe` lets this call read POMs to date undated versions, which the
/// metadata request does. Its checksum sidecars call with `probe` off: on a
/// memo miss (the window just ended) they filter with the dates already
/// known, so they still hash the list the last metadata request served
/// instead of dating the next batch, and they never store a memo.
async fn maven_filter_listing(
    state: &SharedState,
    inputs: crate::services::age_gate_service::AgeGateRepoParams,
    upstream: &MavenGateUpstream<'_>,
    path: &str,
    content: Bytes,
    probe: bool,
) -> Result<FilteredListing, Response> {
    use crate::services::age_gate_maven as gate;
    use crate::services::age_gate_service::{AgeGateMode, AgeGateService};

    let Some((group_id, artifact_id)) = parse_metadata_path(path) else {
        return Ok(FilteredListing::whole(content));
    };
    let Some(params) = maven_gate_policy(state, inputs).await? else {
        return Ok(FilteredListing::whole(content));
    };
    // The identity is the request path's, never the document's own ids.
    let package = format!("{group_id}:{artifact_id}");
    let Some(svc) = state.age_gate_service.as_deref() else {
        return Err(proxy_helpers::age_gate_unavailable_response(
            upstream.repo_key,
            &package,
        ));
    };
    let Ok(xml) = std::str::from_utf8(&content) else {
        return Err(unfilterable_gated_metadata_response(
            upstream.repo_key,
            &package,
            "non_utf8",
        ));
    };
    let Some(doc) = gate::metadata_versions(xml) else {
        if !metadata_declares_versions(xml) {
            return Ok(FilteredListing::whole(content));
        }
        return Err(unfilterable_gated_metadata_response(
            upstream.repo_key,
            &package,
            "unparseable",
        ));
    };
    if doc.gated_newest_first.is_empty() {
        return Ok(FilteredListing::whole(content));
    }

    // The memo key of this pass, set only where a pass can leave versions
    // undated (POM dating), and whether it did, i.e. whether the next pass
    // could list more (#6284).
    let mut memo_key: Option<gate::ListingMemoKey> = None;
    // Before the gate state is read, see `remember_listing_since`.
    let epoch = crate::services::age_gate_service::decision_epoch();
    let mut left_undated = false;
    // The versions this pass left undated without reading their POM: past
    // the probe budget, or on a checksum request, which has none (#6786).
    let mut unprobed: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Held from the memo check to the memo store, so concurrent passes over
    // one document serve one result (#6284).
    let mut _pass_in_flight: Option<tokio::sync::OwnedMutexGuard<()>> = None;

    let versions: Vec<(String, Option<chrono::DateTime<chrono::Utc>>)> = match params.age_gate_mode
    {
        // `evaluate_versions_batch` substitutes this server's observations.
        AgeGateMode::FirstSeen => doc
            .gated_newest_first
            .iter()
            .map(|v| (v.clone(), None))
            .collect(),
        AgeGateMode::UpstreamPublishTime => {
            let bound = doc
                .last_updated
                .as_deref()
                .and_then(gate::parse_last_updated);
            if AgeGateService::meets_age_threshold(
                bound,
                params.age_gate_min_age_days,
                chrono::Utc::now(),
            ) {
                doc.gated_newest_first
                    .iter()
                    .map(|v| (v.clone(), bound))
                    .collect()
            } else {
                // #6284: a recent pass over this document that left versions
                // undated answers for it, so the metadata and its checksum
                // requests hash one body.
                let key = gate::ListingMemoKey::new(
                    params.id,
                    upstream.upstream_url,
                    path,
                    params.age_gate_min_age_days,
                    params.age_gate_mode.as_str(),
                    &content,
                );
                // A concurrent pass over this document finishes first; this
                // one then reads what it stored, or runs on its dates.
                _pass_in_flight = Some(gate::serialize_listing_pass(&key).await);
                if let Some(memoized) = gate::memo_listing(&key).await {
                    if memoized != content {
                        crate::services::metrics_service::record_age_gate_filtered_metadata(
                            &params.key,
                            crate::services::age_gate_service::format_label(&params.format),
                        );
                    }
                    return Ok(FilteredListing {
                        bytes: memoized,
                        dating: true,
                    });
                }
                memo_key = Some(key);
                // The directory the document was requested from: each
                // version's POM is read next to it, as a download of that
                // version would read it.
                let metadata_dir = crate::services::proxy_service::normalize_cache_path(path)
                    .rsplit_once('/')
                    .map(|(dir, _)| dir.to_string())
                    .unwrap_or_default();
                let targets: Vec<gate::MavenGateTarget> = doc
                    .gated_newest_first
                    .iter()
                    .map(|version| gate::MavenGateTarget {
                        package: package.clone(),
                        group_id: group_id.clone(),
                        artifact_id: artifact_id.clone(),
                        version: version.clone(),
                        version_dir: format!("{metadata_dir}/{version}"),
                    })
                    .collect();
                // Already dated versions cost nothing; the probe budget goes
                // to the newest undated ones, so successive listings date the
                // rest instead of re-probing the same newest versions.
                let mut known: Vec<Option<chrono::DateTime<chrono::Utc>>> =
                    Vec::with_capacity(targets.len());
                for target in &targets {
                    known.push(
                        gate::memo_publish_time(params.id, upstream.upstream_url, target).await,
                    );
                }
                let undated: Vec<usize> = (0..targets.len())
                    .filter(|&i| known[i].is_none())
                    // A checksum request has no budget (#6284).
                    .take(if probe {
                        gate::LISTING_MAX_POM_PROBES
                    } else {
                        0
                    })
                    .collect();
                // Plain loops (no iterator-adapter closures): a closure
                // returning a future that borrows the proxy is not
                // provably `Send` for the handler's future.
                for chunk in undated.chunks(gate::LISTING_POM_CONCURRENCY) {
                    let mut batch = Vec::with_capacity(chunk.len());
                    for &i in chunk {
                        let target = &targets[i];
                        let repo_id = params.id;
                        batch.push(async move {
                            (i, maven_pom_publish_time(upstream, repo_id, target).await.0)
                        });
                    }
                    for (i, published) in futures::future::join_all(batch).await {
                        known[i] = published;
                    }
                }
                left_undated = known.iter().any(Option::is_none);
                let probed: std::collections::HashSet<usize> = undated.iter().copied().collect();
                let mut out = Vec::with_capacity(targets.len());
                for (i, (target, published)) in targets.iter().zip(known).enumerate() {
                    if published.is_none() && !probed.contains(&i) {
                        unprobed.insert(target.version.clone());
                    }
                    out.push((target.version.clone(), published));
                }
                out
            }
        }
    };

    // #6786: a version this pass did not try to date is withheld from the
    // listing but gets no pending review here. Nothing says it is young; a
    // later pass dates it, and a download of it dates it from its own POM and
    // records a review when it is. A version whose POM was read and gave no
    // date is still reviewed: that review is one an admin can act on.
    let blocked = svc
        .evaluate_versions_batch_except(&params, &package, &versions, &unprobed)
        .await
        .map_err(|e| e.into_response())?;
    let served = if blocked.is_empty() {
        content.clone()
    } else {
        crate::services::metrics_service::record_age_gate_filtered_metadata(
            &params.key,
            crate::services::age_gate_service::format_label(&params.format),
        );
        rewrite_gated_listing(xml, &blocked, upstream.repo_key, &package)?
    };
    // First writer wins (passes over one document are serialized above, so
    // this is a backstop): every client in the window gets the same bytes and
    // checksums.
    let served = match memo_key {
        Some(key) if left_undated && probe => {
            gate::remember_listing_since(epoch, key, served).await
        }
        _ => served,
    };
    Ok(FilteredListing {
        bytes: served,
        dating: left_undated,
    })
}

/// What [`maven_filter_listing`] serves for a metadata document.
#[derive(Debug)]
struct FilteredListing {
    bytes: Bytes,
    /// Versions were still undated (#6284): the document lists more once
    /// later passes date them, so the response is not for shared caches.
    dating: bool,
}

impl FilteredListing {
    fn whole(bytes: Bytes) -> Self {
        Self {
            bytes,
            dating: false,
        }
    }
}

/// Refuse a Maven/sbt proxy path that the upstream request could read
/// differently from the classified and cached path (#4100): a decoded `?`
/// or `#` becomes a query or fragment when joined into the upstream URL,
/// `;` is a path parameter (`;jsessionid=`) and a trailing `.` is stripped
/// by Jetty/Tomcat-based upstreams (Nexus, Artifactory). Control characters
/// (C0 incl. tab/CR/LF, and DEL) are removed by URL parsing, so
/// `widget-1.0.ja%09r` reached upstream as `widget-1.0.jar` while being
/// classified as something else; a space is likewise not a Maven path
/// character, and a literal `%` (from `%25`) would be decoded AGAIN by a
/// double-decoding upstream. Any of them lets one spelling fetch another
/// file's bytes. No legitimate Maven or Ivy path contains them. Checked
/// before classification and before any fetch.
///
/// Also refused: an allowlisted (unscanned) file name UNDER a segment that is
/// itself a JVM archive name (`.../widget-1.0.jar/x.pom`). The allowlist
/// decides on the final segment only, and an upstream that serves PATH_INFO
/// for static files answers that request with the jar's bytes, unscanned. No
/// Maven or Ivy layout nests a file under an archive.
pub(crate) fn reject_ambiguous_proxy_path(path: &str) -> Result<(), Response> {
    let normalized = crate::services::proxy_service::normalize_cache_path(path);
    let ambiguous = |c: char| matches!(c, '?' | '#' | ';' | '%' | ' ') || c.is_ascii_control();
    if normalized.contains(ambiguous) || normalized.ends_with('.') {
        return Err(AppError::Validation(
            "proxied path must not contain '?', '#', ';', '%', spaces or control characters, \
             or end with '.'"
                .to_string(),
        )
        .into_response());
    }
    if let Some((dirs, filename)) = normalized.rsplit_once('/') {
        if is_unscanned_jvm_companion(filename) && dirs.split('/').any(is_jvm_archive_name) {
            return Err(AppError::Validation(
                "proxied path must not nest a file under an archive".to_string(),
            )
            .into_response());
        }
    }
    Ok(())
}

/// The canonical `(cache_key, scannable)` decision for a Maven or sbt proxy
/// path (#4365 item 1): everything is scanned except the known non-package
/// files of [`is_unscanned_jvm_companion`], decided on the cache key's file
/// name.
pub(crate) fn jvm_proxy_serve_key(path: &str) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::proxy_serve_key(path, |file| !is_unscanned_jvm_companion(file))
}

/// A proxied request the scan-on-proxy gate must see (#4100).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JvmScanTarget {
    /// The request path normalized EXACTLY as the proxy cache keys it
    /// ([`normalize_cache_path`](crate::services::proxy_service::normalize_cache_path)),
    /// which is also the path the gate fetches and caches under. Classifying
    /// any other spelling would let an alias of a refused archive (a trailing
    /// `/`) stream the same cached bytes unscanned.
    pub path: String,
    /// The coordinate the path names, when it parses. `None` is still
    /// scanned, with no identity pin.
    pub coordinate: Option<JvmArchiveCoordinate>,
}

/// Whether a proxied Maven-layout request goes through the scan gate and,
/// if so, what it is requested as (#4100). Everything is scanned EXCEPT the
/// known non-package files of [`is_unscanned_jvm_companion`], decided on the
/// cache-normalized path's file name, so ANY spelling that reaches a cache
/// entry is classified as that entry. The coordinate is only identity, and
/// only for a `.jar`/`.war`/`.ear` whose path parses as a Maven coordinate;
/// anything else is scanned with no pin. A classifier (`-tests`,
/// `-linux-x86_64`, ...) names the same coordinate, since Maven's archiver
/// writes the project's `pom.properties` into every classified jar it builds.
pub(crate) fn maven_scan_target(path: &str) -> Option<JvmScanTarget> {
    let key = jvm_proxy_serve_key(path);
    if !key.scannable {
        return None;
    }
    let path = key.cache_key;
    let filename = path.rsplit('/').next().unwrap_or(&path);
    let coordinate = is_jvm_archive_name(filename)
        .then(|| MavenHandler::parse_coordinates(&path).ok())
        .flatten()
        .map(|coords| JvmArchiveCoordinate {
            group_id: coords.group_id,
            artifact_id: coords.artifact_id,
            version: coords.version,
        });
    Some(JvmScanTarget { path, coordinate })
}

/// What a proxied JVM archive is served as (#3003 for #4100).
///
/// The coordinate comes from the request; it is pinned ONLY when the
/// archive's own `META-INF/maven/<groupId>/<artifactId>/pom.properties`
/// agrees (the #3603/#3604 `pin_agrees_with_content` rule), because that is
/// the entry the CVE engine catalogs the archive from:
///
/// * agrees -> `Established`: the engine must actually grade that
///   `artifactId@version` before a clean verdict is trusted.
/// * declares a DIFFERENT coordinate for the requested `groupId:artifactId`,
///   or the bytes are not a readable archive -> `Unestablished`: these bytes
///   are not what they are served as, so nothing a scanner says about them
///   can be vouched for (fail-closed 423, fail-open loudly pending).
/// * no such entry -> `NotApplicable`. Gradle- and sbt-built jars do not
///   write one, so withholding them would lock a large share of Maven
///   Central under fail-closed; they are scanned without the assessment
///   gate (findings still block), exactly as before #3003.
/// * no request coordinate (an Ivy path that does not parse) ->
///   `NotApplicable` for the same reason.
pub(crate) fn jvm_archive_identity(
    coordinate: Option<&JvmArchiveCoordinate>,
    bytes: &Bytes,
) -> proxy_helpers::ProxyScanIdentity {
    use crate::services::scanner_service::{
        maven_archive_claim, pin_agrees_with_content, ComponentEcosystem, ExpectedComponent,
        MavenArchiveClaim,
    };
    let Some(c) = coordinate else {
        return proxy_helpers::ProxyScanIdentity::NotApplicable;
    };
    if matches!(
        maven_archive_claim(bytes, &c.group_id, &c.artifact_id),
        MavenArchiveClaim::Absent
    ) {
        return proxy_helpers::ProxyScanIdentity::NotApplicable;
    }
    // One agreement rule for every ecosystem (#3603): the scanner's
    // `pin_agrees_with_content`, which also rejects an unreadable archive.
    let pin = ExpectedComponent::new(
        ComponentEcosystem::Maven,
        &format!("{}:{}", c.group_id, c.artifact_id),
        &c.version,
    );
    // The Maven arm reads `pom.properties` from the archive, not a file name.
    if pin_agrees_with_content(bytes, &pin, "") {
        proxy_helpers::ProxyScanIdentity::Established(pin)
    } else {
        proxy_helpers::ProxyScanIdentity::Unestablished
    }
}

/// The 200 for a JVM archive the scan gate let through: the buffered bytes,
/// verbatim (so the coding they arrived under is declared, #3149/#3184).
pub(crate) fn scanned_jvm_archive_response(
    content_type: &str,
    body: proxy_helpers::ScannedProxyBody,
) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(CONTENT_LENGTH, body.bytes.len().to_string())
        .header("X-Checksum-SHA256", &body.digest);
    // #4573: the buffered bytes are what the client stores, so their SHA-1 and
    // MD5 are exact. Not for a content-coded body: the client verifies the
    // decoded file, and these would be digests of the coding.
    if body.content_encoding.is_none() {
        builder = builder
            .header(
                MAVEN_CHECKSUM_SHA1_HEADER,
                compute_checksum(&body.bytes, ChecksumType::Sha1),
            )
            .header(
                MAVEN_CHECKSUM_MD5_HEADER,
                compute_checksum(&body.bytes, ChecksumType::Md5),
            );
    }
    if let Some(enc) = body.content_encoding {
        builder = builder.header(axum::http::header::CONTENT_ENCODING, enc);
    }
    builder.body(Body::from(body.bytes)).unwrap()
}

/// Maven Resolver's "Remote Included" checksum headers (#4573). A download
/// response that carries one lets the client skip its separate `.sha1` (or
/// `.md5`) request; Maven Central sends both.
const MAVEN_CHECKSUM_SHA1_HEADER: &str = "X-Checksum-SHA1";
const MAVEN_CHECKSUM_MD5_HEADER: &str = "X-Checksum-MD5";

/// Add the #4573 checksum headers to a Maven download response. A value that
/// is not lowercase hex of the algorithm's length is dropped, so a malformed
/// stored or upstream checksum is never forwarded as a header the client
/// would then fail the download on.
fn insert_maven_checksum_headers(
    headers: &mut axum::http::HeaderMap,
    sha1: Option<&str>,
    md5: Option<&str>,
) {
    fn is_hex_of_len(value: &str, len: usize) -> bool {
        value.len() == len
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
    for (name, value, len) in [
        (MAVEN_CHECKSUM_SHA1_HEADER, sha1, 40),
        (MAVEN_CHECKSUM_MD5_HEADER, md5, 32),
    ] {
        if let Some(value) = value.filter(|v| is_hex_of_len(v, len)) {
            if let Ok(value) = axum::http::HeaderValue::from_str(value) {
                headers.insert(name, value);
            }
        }
    }
}

/// The SHA-1 a Remote repository already holds for `path`: its cached `.sha1`
/// sidecar, read from the proxy cache only (#4573). Never contacts the
/// upstream, so a warm serve does not wait on an upstream round trip for a
/// header, and an absent, expired or unparseable sidecar is `None` (the client
/// then requests the `.sha1` itself, as before).
///
/// Only for a released package asset ([`maven_sha1_sidecar_gate_applies`]):
/// such a body was committed only after it matched this very sidecar
/// (GHSA-qxv7-p3mq-88fv), so the two agree. A `-SNAPSHOT` asset is mutable and
/// its cached sidecar may describe an older deploy.
async fn cached_maven_sha1(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_key: &str,
    path: &str,
) -> Option<String> {
    if !maven_sha1_sidecar_gate_applies(path) {
        return None;
    }
    let cached = proxy
        .get_auxiliary_cached_artifact_by_path(repo_key, &format!("{path}.sha1"))
        .await
        .ok()
        .flatten()?;
    match parse_maven_sha1_sidecar(&cached.content)? {
        crate::services::proxy_service::CacheCommitDigest::Sha1Hex(hex) => Some(hex),
        _ => None,
    }
}

/// The SHA-1 to state for a Remote repository's serve of `path`.
///
/// A GET states only what is already cached ([`cached_maven_sha1`]): its own
/// body fills the cache, so the next GET has the sidecar. A HEAD has no body
/// to do that, and a cold path would stay headerless however often it was
/// probed, so a HEAD that finds nothing cached resolves the sidecar through
/// the proxy cache (#4963), the fetch a client would otherwise make itself.
/// That fetch is cached or negative-cached, so it happens once per path.
async fn maven_remote_sha1(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: Uuid,
    repo_key: &str,
    upstream_url: &str,
    path: &str,
    is_head: bool,
) -> Option<String> {
    if let Some(cached) = cached_maven_sha1(proxy, repo_key, path).await {
        return Some(cached);
    }
    if !is_head {
        return None;
    }
    match resolve_maven_sha1_sidecar(proxy, repo_id, repo_key, upstream_url, path).await? {
        crate::services::proxy_service::CacheCommitDigest::Sha1Hex(hex) => Some(hex),
        _ => None,
    }
}

/// Build a Virtual's response from its winning member's result (#4573, #4963):
/// count a hosted winner once, and state the checksums of the member that
/// actually served, never another member's.
///
/// A Remote member's fill is gated on its sidecar
/// ([`maven_member_commit_digest`]), but a body that failed the check is still
/// streamed, so the two can disagree if the upstream's do. The
/// client then fails the download on the header exactly as it would on the
/// `.sha1` it would otherwise request from that member.
///
/// `members` are the ones the winner was resolved from. The winner is known
/// only once the walk ends, so the sidecar read runs after it rather than
/// alongside the content open as on the direct Remote route.
async fn maven_virtual_response(
    state: &SharedState,
    proxy: Option<&crate::services::proxy_service::ProxyService>,
    members: &[crate::models::repository::Repository],
    (result, origin): (
        crate::services::proxy_service::StreamingFetchResult,
        proxy_helpers::VirtualServeOrigin,
    ),
    path: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    use proxy_helpers::VirtualServeOrigin as Origin;
    let (sha1, md5) = match &origin {
        Origin::Hosted(artifact_id) => {
            crate::services::artifact_service::record_download(&state.db, *artifact_id, ctx).await;
            hosted_maven_checksums(&state.db, *artifact_id)
                .await
                .unwrap_or_default()
        }
        Origin::Remote { repo_id, repo_key } => {
            let upstream_url = members
                .iter()
                .find(|member| member.id == *repo_id)
                .and_then(|member| member.upstream_url.as_deref());
            let sha1 = match (proxy, upstream_url) {
                (Some(proxy), Some(upstream_url)) => {
                    maven_remote_sha1(proxy, *repo_id, repo_key, upstream_url, path, ctx.is_head)
                        .await
                }
                _ => None,
            };
            (sha1, None)
        }
        Origin::Unrecorded => (None, None),
    };
    let mut response =
        proxy_helpers::stream_fetch_result(result, content_type_for_path(path), None)?;
    if response.status() == StatusCode::OK {
        insert_maven_checksum_headers(response.headers_mut(), sha1.as_deref(), md5.as_deref());
    }
    Ok(response)
}

/// The stored SHA-1 and MD5 of a hosted artifact row (#4573), for a virtual
/// repository's serve from a hosted member. `None` when the row is gone or
/// the lookup fails: the header is an optimisation, never a reason to fail
/// the download.
async fn hosted_maven_checksums(
    db: &sqlx::PgPool,
    artifact_id: Uuid,
) -> Option<(Option<String>, Option<String>)> {
    sqlx::query_as::<_, (Option<String>, Option<String>)>(
        "SELECT checksum_sha1, checksum_md5 FROM artifacts WHERE id = $1",
    )
    .bind(artifact_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
}

/// A Remote repository (a Virtual's member on the walk) a Maven file is
/// proxied from.
struct MavenRemote<'a> {
    proxy: &'a Arc<crate::services::proxy_service::ProxyService>,
    repo_id: Uuid,
    repo_key: &'a str,
    upstream_url: &'a str,
}

/// Inline scan-and-block for one proxied Maven package archive (#4100), on
/// the generic gate ([`proxy_helpers::serve_scanned_proxy_file`]). Cached
/// under the same path the streaming route commits to, so the buffered and
/// streaming arms share one cache entry and one catalog row.
async fn serve_scanned_maven_archive(
    state: &SharedState,
    remote: &MavenRemote<'_>,
    path: &str,
    coordinate: Option<&JvmArchiveCoordinate>,
    (action, severity_gate): (
        crate::services::proxy_scan_service::ProxyScanAction,
        crate::services::proxy_scan_service::ProxySeverityGate,
    ),
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let filename = path.rsplit('/').next().unwrap_or(path);
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id: remote.repo_id,
        repo_key: remote.repo_key,
        fetch_base: remote.upstream_url,
        // `Maven` for a `gradle` repository too: both share the Maven cache
        // classifier (#3459).
        format: RepositoryFormat::Maven,
        source_path: path,
        cache_path: path,
        filename,
        action,
        severity_gate,
        ctx: Some(ctx),
    };
    let file = MavenScannedArchive::new(remote, path, coordinate);
    proxy_helpers::serve_scanned_proxy_file(state, remote.proxy, &req, &file).await
}

/// The `.sha1` sidecar resolution a buffered Maven gate checks its body
/// against, started before the body fetch so the two overlap.
type SidecarTask =
    tokio::task::JoinHandle<Option<crate::services::proxy_service::CacheCommitDigest>>;

/// The Maven half of the generic proxy scan gate. The wrapper records the
/// download on both serve arms, including the unscanned over-cap stream.
struct MavenScannedArchive<'a> {
    proxy: &'a Arc<crate::services::proxy_service::ProxyService>,
    upstream_url: &'a str,
    coordinate: Option<&'a JvmArchiveCoordinate>,
    /// Spawned at construction (only where
    /// [`maven_sha1_sidecar_gate_applies`]), awaited in `after_buffered_fetch`:
    /// the sidecar round trip runs alongside the capped body fetch instead of
    /// after it, as the streaming arm defers it (#3982).
    sidecar: std::sync::Mutex<Option<SidecarTask>>,
}

impl<'a> MavenScannedArchive<'a> {
    fn new(
        remote: &MavenRemote<'a>,
        path: &str,
        coordinate: Option<&'a JvmArchiveCoordinate>,
    ) -> Self {
        let sidecar = maven_sha1_sidecar_gate_applies(path).then(|| {
            let proxy = Arc::clone(remote.proxy);
            let (repo_id, repo_key) = (remote.repo_id, remote.repo_key.to_string());
            let (upstream_url, path) = (remote.upstream_url.to_string(), path.to_string());
            tokio::spawn(async move {
                resolve_maven_sha1_sidecar(&proxy, repo_id, &repo_key, &upstream_url, &path).await
            })
        });
        Self {
            proxy: remote.proxy,
            upstream_url: remote.upstream_url,
            coordinate,
            sidecar: std::sync::Mutex::new(sidecar),
        }
    }

    /// Take the pre-started sidecar resolution (at most once).
    async fn expected_sha1(&self) -> Option<String> {
        use crate::services::proxy_service::CacheCommitDigest;
        let task = self.sidecar.lock().ok()?.take()?;
        match task.await {
            Ok(Some(CacheCommitDigest::Sha1Hex(expected))) => Some(expected),
            _ => None,
        }
    }
}

/// Evict a sidecar-mismatched body from the proxy cache, retrying once
/// (#4100). `false` means it is STILL cached after two attempts.
async fn evict_with_one_retry<F, Fut>(mut evict: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = crate::error::Result<()>>,
{
    for attempt in 1..=2 {
        match evict().await {
            Ok(()) => return true,
            Err(e) => warn!(attempt, error = %e, "failed to evict sidecar-mismatched maven body"),
        }
    }
    false
}

#[async_trait::async_trait]
impl proxy_helpers::ScannedProxyFile for MavenScannedArchive<'_> {
    const LABEL: &'static str = "maven archive";

    fn synthetic_content_type(filename: &str) -> String {
        content_type_for_path(filename).to_string()
    }

    fn identity(
        &self,
        _req: &proxy_helpers::ScannedProxyRequest<'_>,
        bytes: &Bytes,
        _digest: &str,
    ) -> proxy_helpers::ProxyScanIdentity {
        jvm_archive_identity(self.coordinate, bytes)
    }

    /// GHSA-qxv7-p3mq-88fv on the buffered arm: the capped fetch cannot gate
    /// its cache commit on the `.sha1` sidecar the way the streaming arm
    /// does, so the committed bytes are checked here instead. A mismatch is
    /// evicted from the proxy cache and REFUSED with 502, exactly like
    /// Cargo's index `cksum` mismatch: the bytes are not what upstream
    /// published, so they are never scanned, served or recorded (a virtual
    /// walk treats it as this member's miss). Release coordinates only,
    /// exactly like the streaming gate; no sidecar, nothing to check.
    async fn after_buffered_fetch(
        &self,
        _state: &SharedState,
        req: &proxy_helpers::ScannedProxyRequest<'_>,
        bytes: &Bytes,
        _digest: &str,
    ) -> Result<(), Response> {
        let Some(expected) = self.expected_sha1().await else {
            return Ok(());
        };
        let actual = hex::encode(sha1::Sha1::digest(&bytes[..]));
        if actual == expected {
            return Ok(());
        }
        warn!(
            repo_key = %req.repo_key, path = %req.cache_path,
            expected = %expected, actual = %actual,
            "maven proxy body disagrees with its .sha1 sidecar; evicting it and refusing the pull"
        );
        let evicted = evict_with_one_retry(|| {
            self.proxy
                .invalidate_cache_by_key(req.repo_key, req.cache_path)
        })
        .await;
        if !evicted {
            // Still cached: refuse with a retryable 503 rather than the 502
            // "upstream is wrong" answer. The gate re-checks the sidecar on
            // every warm hit, so this route never serves it; routes that do
            // not re-verify a warm entry are #4365 item 2 (commit only after
            // the gate).
            tracing::error!(
                repo_key = %req.repo_key, path = %req.cache_path,
                "sidecar-mismatched maven body could not be evicted from the proxy cache"
            );
            return Err(AppError::ServiceUnavailable(format!(
                "upstream {} does not match its .sha1 sidecar and could not be evicted",
                req.filename
            ))
            .into_response());
        }
        Err(AppError::BadGateway(format!(
            "upstream {} does not match its .sha1 sidecar",
            req.filename
        ))
        .into_response())
    }

    async fn serve_unscanned_stream(
        &self,
        _state: &SharedState,
        req: &proxy_helpers::ScannedProxyRequest<'_>,
    ) -> Result<Response, Response> {
        maven_remote_stream(
            self.proxy,
            req.repo_id,
            req.repo_key,
            self.upstream_url,
            req.source_path,
            false,
        )
        .await
    }

    fn scanned_response(
        &self,
        req: &proxy_helpers::ScannedProxyRequest<'_>,
        body: proxy_helpers::ScannedProxyBody,
        _pending: bool,
    ) -> Response {
        scanned_jvm_archive_response(content_type_for_path(req.filename), body)
    }
}

// ---------------------------------------------------------------------------
// GET /maven/{repo_key}  (and /maven/{repo_key}/) — Repository root probe
// ---------------------------------------------------------------------------

/// Handle a request for the repository root — i.e. `GET /maven/<repo>/` with
/// no artifact path after the repo key.
///
/// In axum 0.7 the wildcard segment `*path` in `/:repo_key/*path` does NOT
/// match when the trailing segment is empty (just a `/`).  That means the
/// route that serves ordinary artifact downloads never fires for the bare root
/// URL, and the framework falls back to a generic 404.  This handler fills
/// the gap by explicitly matching `/:repo_key` (and `/:repo_key/`).
///
/// Behaviour by repo type:
/// * **Remote (proxy)**: forward the request to the upstream root URL
///   (`<upstream_url>` with no path appended) and return whatever the upstream
///   returns.  The response is cached under the sentinel path `"_root_"` so
///   repeated probes are served from cache without hitting the upstream.
/// * **Virtual (group)**: walk members in priority order; return the upstream
///   root from the first Remote member that responds successfully.
/// * **Local / Staging**: return 404 — hosted repos have no upstream to
///   forward to, so there is no meaningful root content to serve.
///
/// This makes `GET /maven/<proxy-repo>/` consistent with every other path
/// against the same repo (which all proxy transparently).  Tools that probe
/// `<registry>/` to verify credentials or check repo existence now work
/// correctly for Maven proxy and group repos.  Fixes #1880.
async fn download_root(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_maven_repo(&state.db, &repo_key, &state.repo_cache).await?;

    if repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            // Build the minimal Repository value that ProxyService needs.
            // fetch_artifact_with_cache_path(fetch_path="", cache_path="_root_")
            // fetches `upstream_url + ""` = upstream root and stores the result
            // under the non-empty sentinel key "_root_" to satisfy the cache-
            // path validation that rejects empty strings.
            let remote = proxy_helpers::build_remote_repo(repo.id, &repo_key, upstream_url);
            let proxy_helpers::CachedBody {
                content,
                content_type,
                content_encoding,
                stale_since,
                ..
            } = proxy
                .fetch_artifact_with_cache_path(&remote, "", "_root_")
                .await
                .map_err(|e| e.into_response())?;
            return Ok(forward_root_verbatim(
                content,
                content_type,
                content_encoding,
                stale_since,
            ));
        }
    }

    if repo.repo_type == RepositoryType::Virtual {
        // Caller-authorized member walk (#3323): the root listing reveals which
        // upstream a virtual fronts, and that upstream may be reached with a
        // private member's stored credentials.
        let members =
            proxy_helpers::authorized_virtual_members(&state.db, auth.as_ref(), repo.id).await?;
        for member in &members {
            if member.repo_type == RepositoryType::Remote {
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&member.upstream_url, &state.proxy_service)
                {
                    let remote =
                        proxy_helpers::build_remote_repo(member.id, &member.key, upstream_url);
                    if let Ok(proxy_helpers::CachedBody {
                        content,
                        content_type,
                        content_encoding,
                        stale_since,
                        ..
                    }) = proxy
                        .fetch_artifact_with_cache_path(&remote, "", "_root_")
                        .await
                    {
                        return Ok(forward_root_verbatim(
                            content,
                            content_type,
                            content_encoding,
                            stale_since,
                        ));
                    }
                }
            }
        }
    }

    Err(AppError::NotFound("Repository root not available".to_string()).into_response())
}

/// Build the response for an upstream root body that is forwarded VERBATIM
/// (#3211). Thin alias for the shared
/// [`proxy_helpers::forward_verbatim_metadata`] (#3260) with Maven's root
/// default `Content-Type`: the general form was extracted from this function,
/// so keeping a second copy here would be the duplicate the extraction exists
/// to remove (the jscpd duplication gate scores changed files).
///
/// The bytes are sent exactly as the upstream (or the proxy cache) produced
/// them, so the upstream `Content-Encoding` must be re-declared when present
/// (RFC 9110 §8.4 — the representation header describes the coding applied to
/// the bytes as transferred), and `Content-Length` is the length of those
/// coded bytes (RFC 9110 §8.6). Dropping the coding while keeping the coded
/// bytes was #3211: clients stored a compressed root document as if it were
/// plain.
fn forward_root_verbatim(
    content: Bytes,
    content_type: Option<String>,
    content_encoding: Option<String>,
    stale_since: Option<chrono::DateTime<chrono::Utc>>,
) -> Response {
    proxy_helpers::forward_verbatim_metadata(
        content,
        content_type,
        "text/html",
        content_encoding,
        stale_since,
    )
}

// ---------------------------------------------------------------------------
// GET /maven/{repo_key}/*path — Download artifact/metadata/checksum
// ---------------------------------------------------------------------------

async fn download(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, path)): Path<(String, String)>,
    headers: HeaderMap,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_maven_repo(&state.db, &repo_key, &state.repo_cache).await?;
    // #4100: a proxied path the upstream could read as a different file than
    // the one classified and cached here is refused before anything else.
    if repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual {
        reject_ambiguous_proxy_path(&path)?;
    }
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;

    // Curation enforcement (#2930): block a curated artifact pull on a
    // remote/virtual repo. The package identity is `groupId:artifactId`
    // (`maven_proxy_package_name`, the same shape the proxy-sync catalog uses),
    // so a rule authored for the curation catalog matches here. Metadata and
    // checksum/signature sidecars derive no package identity (the helper returns
    // `None`) and pass through untouched; hosted repos / curation-off are no-ops.
    //
    // Both the name and the version come from the cache-normalized path
    // (#4365 item 6), so a trailing `/` cannot dodge a rule.
    if let Some((pkg, version)) = maven_curation_target(&path) {
        proxy_helpers::enforce_curation(&state.db, &repo, &pkg, version.as_deref()).await?;
    }

    // 1. Check if this is a checksum request for metadata.
    //    Always compute the checksum from the actual metadata XML bytes
    //    so the result is guaranteed to match what this same URL returns
    //    for the base maven-metadata.xml request — regardless of whether
    //    the repo is local, remote, or virtual (with merge).
    if let Some((base_path, checksum_type)) = parse_checksum_path(&path) {
        if MavenHandler::is_metadata(base_path) {
            let (content, marks) = fetch_maven_metadata_bytes(
                &state,
                &repo,
                &repo_key,
                base_path,
                auth.as_ref(),
                false,
            )
            .await?;
            let checksum = compute_checksum(&content, checksum_type);
            let mut response = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(checksum))
                .unwrap();
            // The checksum describes the body the metadata route serves, so
            // it carries the same partial and stale marks (#5621, #5616).
            marks.apply(&mut response);
            return Ok(response);
        } else if MavenHandler::is_prefixes_file(base_path) {
            // Always the GENERATED checksum, never a stored sidecar: a hosted
            // repo's upload handler accepts `PUT .../.meta/prefixes.txt.sha1`
            // (any `*.sha1` is stored with no coordinate parsing), but that
            // object is unreachable by GET — this branch answers first and
            // unconditionally. Deliberate (the generated-wins direction is
            // the safe one, #3382 review finding 10), not a bug to "fix" by
            // making the stored sidecar readable again.
            let content = serve_maven_prefixes_bytes(&state, &repo, auth.as_ref()).await?;
            let checksum = compute_checksum(&content, checksum_type);
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(checksum))
                .unwrap());
        }
    }

    // 2a. Check if this is a maven-metadata.xml request
    if MavenHandler::is_metadata(&path) {
        let (content, marks) =
            fetch_maven_metadata_bytes(&state, &repo, &repo_key, &path, auth.as_ref(), true)
                .await?;
        // A partial merge is never a 304 against the complete document's
        // validator, and carries none of its own (#5621).
        let conditional = if marks.is_partial() {
            HeaderMap::new()
        } else {
            headers
        };
        let mut response =
            cache_headers::cacheable_response(content.to_vec(), "text/xml", &conditional);
        // #6284: the checksums of exactly this body (#4573 headers), so a
        // client that reads them needs no separate sidecar request, which a
        // different replica could answer from a different dating pass.
        if response.status() == StatusCode::OK {
            insert_maven_checksum_headers(
                response.headers_mut(),
                Some(&compute_checksum(&content, ChecksumType::Sha1)),
                Some(&compute_checksum(&content, ChecksumType::Md5)),
            );
        }
        marks.apply(&mut response);
        return Ok(response);
    }

    // 2b. `.meta/prefixes.txt` — repository-prefixes file (Maven RRF
    // convention) letting clients/groups skip members that can't contain a
    // given groupId.
    if MavenHandler::is_prefixes_file(&path) {
        let content = serve_maven_prefixes_bytes(&state, &repo, auth.as_ref()).await?;
        // A virtual repo's merge (and a private hosted repo's inventory) is
        // caller-dependent, so a shared cache must not store the `public`
        // response for a credentialed request (#3382 review finding 10;
        // #3406's `negotiated_cache_control`).
        return Ok(cache_headers::cacheable_response_with(
            content.to_vec(),
            "text/plain",
            &headers,
            cache_headers::negotiated_cache_control(&headers),
            None,
        ));
    }

    // 3. Check if this is a checksum request for a stored file
    if let Some((base_path, checksum_type)) = parse_checksum_path(&path) {
        // The `maven/` storage prefix is reserved for Hosted/Staging repos —
        // only the PUT handler ever writes there. Remote proxy repos serve
        // cached content exclusively from `proxy-cache/`, and Virtual repos
        // resolve through their members, so probing `maven/{path}` for them
        // always misses and needlessly touches the reserved prefix (#1547).
        // Restrict the stored-sidecar lookup to repo types that can own objects
        // under `maven/`. (The SNAPSHOT branch below is inherently hosted-only:
        // `resolve_snapshot_artifact` reads the `artifacts` table, which never
        // has rows for Remote/Virtual repos, so it short-circuits for them.)
        // The stored-sidecar reads below fetch a bare `maven/<path>` key with no
        // artifact row scoped to the caller's repository. On repo-isolated
        // (filesystem) backends that is always sound; on shared cloud namespaces
        // (S3/GCS/Azure) the flat key could belong to a *different* repository,
        // so it is served only to the repository the catalog attributes the key
        // to (#2504, #2574 — the same ownership rule as the write guard).
        // Foreign-owned and unattributed keys fall through to the row-gated
        // computed-checksum path below.
        // #2624: new sidecar writes on cloud land at the repo-scoped key,
        // which embeds this repository's id and therefore needs no catalog
        // attribution gate — it cannot name another repository's object.
        let key_scheme = crate::storage::StorageKeyScheme::from_env();
        // #4288 item 2: a checksum names the file it describes, so it gets
        // that file's download gate. Resolved once, before any stored or
        // computed checksum is read, so a held artifact's stored sidecar
        // cannot answer either.
        let hosted_target = if checksum_compute_eligible(&repo.repo_type) {
            let target = resolve_checksum_target(&state.db, repo.id, base_path).await?;
            if let Some(target) = &target {
                gate_checksum_target(&state.db, target).await?;
            }
            target
        } else {
            None
        };
        // #5773: a stored sidecar shares its base artifact's tombstone. The
        // bytes stay in storage for the trash/restore window, so neither the
        // scoped nor the legacy flat sidecar may answer for a withdrawn
        // artifact; the request falls through to the computed-checksum path,
        // whose `hosted_target` is live-only and therefore absent.
        let stored_sidecar_readable = checksum_compute_eligible(&repo.repo_type)
            && !soft_deleted_row_exists(&state.db, repo.id, base_path).await;
        if stored_sidecar_readable {
            if let Some(scoped_key) =
                key_scheme.scoped_read_key(&repo.storage_backend, "maven", repo.id, &path)
            {
                if let Ok(content) = storage.get(&scoped_key).await {
                    // The file the checksum names has no row, so nothing was
                    // gated above: its version decides, as for the file.
                    // The answer is the file's own 409 or 403, on purpose not the
                    // 404 that `gate_checksum_target` gives for a file with a row.
                    if hosted_target.is_none() {
                        super::maven_proxy::enforce_rowless_file_gate(
                            &state.db, repo.id, base_path,
                        )
                        .await?;
                    }
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/plain")
                        .body(Body::from(content))
                        .unwrap());
                }
            }
        }
        let checksum_storage_key = format!("maven/{}", path);
        if stored_sidecar_readable
            && crate::services::maven_flat_attribution::flat_key_readable(
                &state.db,
                repo.id,
                &repo.storage_backend,
                &checksum_storage_key,
            )
            .await
        {
            // First try to find a stored checksum file
            if let Ok(content) = storage.get(&checksum_storage_key).await {
                if hosted_target.is_none() {
                    super::maven_proxy::enforce_rowless_file_gate(&state.db, repo.id, base_path)
                        .await?;
                }
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain")
                    .body(Body::from(content))
                    .unwrap());
            }
        }

        // If this is a SNAPSHOT path, try the stored checksum under the
        // timestamp-resolved filename before falling through to compute. Same
        // shared-namespace hazard as above: the sidecar key is unanchored, so it
        // is served only to its attributed owner (#2504, #2574).
        //
        // #4288 item 2: the timestamped row is the one `hosted_target`
        // resolved and gated above, not a second lookup: a second query could
        // pick a newer (held) upload, or a different row than the exact-path
        // one the artifact read serves.
        if let Some(resolved) = hosted_target.as_ref().filter(|t| t.path != base_path) {
            let resolved_sidecar_path =
                format!("{}.{}", resolved.path, checksum_suffix(checksum_type));
            // Repo-scoped candidate first (#2624): physically owned by
            // this repository, no attribution gate needed.
            if let Some(scoped_key) = key_scheme.scoped_read_key(
                &repo.storage_backend,
                "maven",
                repo.id,
                &resolved_sidecar_path,
            ) {
                if let Ok(content) = storage.get(&scoped_key).await {
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/plain")
                        .body(Body::from(content))
                        .unwrap());
                }
            }
            let resolved_checksum_key = format!("maven/{}", resolved_sidecar_path);
            if crate::services::maven_flat_attribution::flat_key_readable(
                &state.db,
                repo.id,
                &repo.storage_backend,
                &resolved_checksum_key,
            )
            .await
            {
                if let Ok(content) = storage.get(&resolved_checksum_key).await {
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/plain")
                        .body(Body::from(content))
                        .unwrap());
                }
            }
        }

        // Compute checksum from locally-stored artifact (Local/Staging only).
        // Remote repos cache artifacts in the proxy cache, not the `artifacts`
        // table, so the DB lookup inside serve_computed_checksum always fails.
        if let Some(target) = &hosted_target {
            if let Ok(response) =
                serve_computed_checksum(&state, &repo.storage_location(), target, checksum_type)
                    .await
            {
                return Ok(response);
            }
        }

        // Fallback: proxy the checksum file from upstream for remote repos
        if repo.repo_type == RepositoryType::Remote {
            // #4702: a withheld version's checksum answers as its file does.
            maven_remote_age_gate(&state, &repo, &repo_key, &path).await?;
            if let (Some(ref upstream_url), Some(ref proxy)) =
                (&repo.upstream_url, &state.proxy_service)
            {
                let (content, _content_type, _budget_permit) =
                    proxy_helpers::proxy_fetch_capped_budgeted(
                        proxy,
                        repo.id,
                        &repo_key,
                        upstream_url,
                        &path,
                        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
                        // #3459: a `.sha1`/`.md5`/`.sha256`/`.sha512` sidecar of
                        // a RELEASED coordinate is as immutable as the file it
                        // describes. Without the format the classifier sees
                        // `Generic`, has no arm for it, and stamps the
                        // conservative 5-minute mutable TTL — so a Maven build
                        // went back upstream for every checksum it verified.
                        // `Maven` is also correct for a `gradle` repository:
                        // both share `cache_classifier::classify_maven`.
                        RepositoryFormat::Maven,
                    )
                    .await?;
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain")
                    .body(Body::from(content))
                    .unwrap());
            }
        }

        // Virtual repo: try each member in priority order
        if repo.repo_type == RepositoryType::Virtual {
            // #1804: only members the caller could read directly may serve a
            // checksum. A private member's checksum reveals the existence and
            // exact content hash of its artifact, so it must be gated the same
            // way the artifact bytes are.
            //
            // The fallible form (#4308): a failed authorization query is a
            // retryable 503, never an empty member set that answers the
            // definitive 404 Gradle caches as "this checksum does not exist".
            let all_members = proxy_helpers::fetch_virtual_members(&state.db, repo.id).await?;
            // #4987: the dependency-confusion guard of the artifact walk
            // (`serve_artifact`): when a hosted member owns this G:A:V, no
            // Remote member answers for it, so a remote cannot hand out a
            // checksum for a coordinate published locally. It sees every
            // member, narrowed by the caller or not (UNFILTERED-ENFORCEMENT).
            let local_owns = match MavenHandler::parse_coordinates(base_path) {
                Ok(coords) => {
                    proxy_helpers::virtual_non_remote_owns_maven_gav_in(
                        &state.db,
                        repo.id,
                        &all_members,
                        &coords.group_id,
                        &coords.artifact_id,
                        &coords.version,
                    )
                    .await?
                }
                Err(_) => false,
            };
            let members = proxy_helpers::try_authorize_virtual_members_or_challenge(
                &state.db,
                auth.as_ref(),
                repo.id,
                all_members,
            )
            .await?;
            // A locally owned G:A:V asks no Remote member, so no rule applies.
            let members = if local_owns {
                members
            } else {
                maven_curation_members(&state, members, &path).await?
            };
            // #4702: a Remote member whose age gate withholds the version is
            // skipped; if no other member answers, its 451 is the answer.
            let mut age_refusal: Option<Response> = None;

            // A member that could not answer (upstream 5xx, timeout, storage
            // fault) rather than missed makes "not found" unknowable, so a
            // walk nothing serves tells the client to retry (#5495). A
            // permanent answer (upstream 404 or other 4xx, a rejected path)
            // is a miss (#5504): an S3-hosted member answers 403 for a key it
            // does not hold, and retrying a 503 for that never ends.
            let mut member_failed = false;
            // #5810: in strict mode a Remote member that could not answer
            // ends the walk here: a lower member's checksum is not served.
            let fallback = proxy_helpers::virtual_member_fallback(&state.db, repo.id).await;
            for member in &members {
                if member.repo_type == RepositoryType::Remote {
                    if local_owns {
                        continue;
                    }
                    if let Some(refusal) = maven_member_age_gate(&state, member, &path).await? {
                        keep_maven_age_refusal(&mut age_refusal, refusal);
                        continue;
                    }
                    // Remote member: proxy checksum from upstream directly.
                    // serve_computed_checksum always fails — proxy-cached
                    // artifacts are NOT in the `artifacts` table (#1280).
                    if let (Some(ref upstream_url), Some(ref proxy)) =
                        (&member.upstream_url, &state.proxy_service)
                    {
                        match proxy_helpers::proxy_fetch_capped_budgeted(
                            proxy,
                            member.id,
                            &member.key,
                            upstream_url,
                            &path,
                            proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
                            // #3459: the member's OWN format, so a released
                            // coordinate's `.sha1`/`.md5` sidecar classifies
                            // immutable instead of falling to the 5-minute
                            // mutable default a `Generic` stand-in produces.
                            member.format.clone(),
                        )
                        .await
                        {
                            Ok((content, _, _budget_permit)) => {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/plain")
                                    .body(Body::from(content))
                                    .unwrap());
                            }
                            Err(resp) => {
                                let unavailable =
                                    proxy_helpers::is_member_unavailable_response(&resp);
                                if unavailable && fallback.is_strict() {
                                    // An age refusal above keeps precedence (#4702).
                                    return Err(age_refusal.unwrap_or_else(
                                        proxy_helpers::member_unavailable_response,
                                    ));
                                }
                                member_failed |= unavailable;
                            }
                        }
                    }
                } else if member.repo_type.is_hosted() {
                    // Local/Staging member: compute checksum from stored artifact.
                    // #4288 item 2: a held artifact's checksum is refused (404)
                    // and the walk stops there, as the artifact read itself
                    // stops at a gated member.
                    let Some(target) =
                        resolve_checksum_target(&state.db, member.id, base_path).await?
                    else {
                        continue;
                    };
                    gate_checksum_target(&state.db, &target).await?;
                    match serve_computed_checksum(
                        &state,
                        &member.storage_location(),
                        &target,
                        checksum_type,
                    )
                    .await
                    {
                        Ok(response) => return Ok(response),
                        // #5504: the member HAS the row, so a failed read
                        // of its bytes is a failure, never a miss. The
                        // storage error answers 500 (`map_storage_err`) even
                        // when the object is gone, so a row whose object
                        // was lost answers 503 too: the row says it exists.
                        Err(resp) => member_failed |= resp.status() != StatusCode::NOT_FOUND,
                    }
                }
            }
            // A member's age refusal is a definitive answer and keeps
            // precedence (#4702); only a walk that would 404 becomes a 503.
            if let Some(refusal) = age_refusal {
                return Err(refusal);
            }
            if member_failed {
                return Err(proxy_helpers::member_unavailable_response());
            }
        }

        return Err(AppError::NotFound("File not found".to_string()).into_response());
    }

    // 4. Serve the artifact file. Every serve (hosted, proxied, virtual)
    // honours the client's `Range` through the shared helper (#5668): a
    // segmented download (Maven Resolver's, a download manager's) of a
    // 200-with-the-whole-body otherwise stitches the file together wrong.
    let served = serve_artifact(
        &state,
        &repo,
        &repo_key,
        &path,
        auth.as_ref(),
        &headers,
        &ctx,
    )
    .await?;
    proxy_helpers::apply_range_to_streamed_serve(served, &headers, ctx.is_head)
}

/// One virtual member's answer to a Maven metadata fetch in a merge (#5621).
#[derive(Debug, Clone, PartialEq, Eq)]
enum MemberMetadata {
    /// The member's document, and when it was served under the
    /// `stale-if-error` grace the instant its freshness lapsed (#5616).
    Doc {
        xml: String,
        stale_since: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// Nothing to contribute: not a Remote member, or a permanent answer (an
    /// upstream 404 or other permanent 4xx, a body that is not UTF-8).
    Miss,
    /// The member could not answer (an upstream 5xx, a transport failure or
    /// timeout, the virtual member deadline; see
    /// [`crate::services::proxy_service::classify_member_fetch_failure`]), so
    /// whether it lists any version is unknowable.
    Unavailable,
}

impl MemberMetadata {
    /// A fresh document (a hosted member's), or a miss.
    fn from_doc(doc: Option<String>) -> Self {
        doc.map_or(Self::Miss, |xml| Self::Doc {
            xml,
            stale_since: None,
        })
    }
}

/// What the response for a Maven metadata document (or its checksum) must
/// say about how it was built (#5621, #5616).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MetadataMarks {
    /// Virtual members that could not answer, in member order: the merge was
    /// served without them, so the response is marked partial and uncacheable.
    unavailable: Vec<String>,
    /// The oldest instant a body the response was built from stopped being
    /// fresh, when one was served under the `stale-if-error` grace (#4581):
    /// the response carries `Warning: 110` and `X-AK-Stale-Since`.
    stale_since: Option<chrono::DateTime<chrono::Utc>>,
    /// A gated document was built while versions were still being dated
    /// (#6284): later passes list more, so the response is `no-cache` and the
    /// merge is not kept in `VIRTUAL_MAVEN_METADATA_CACHE`.
    dating: bool,
}

impl MetadataMarks {
    fn stale(&mut self, since: Option<chrono::DateTime<chrono::Utc>>) {
        if let Some(since) = since {
            self.stale_since = Some(self.stale_since.map_or(since, |s| s.min(since)));
        }
    }

    fn unavailable(&mut self, member: &str) {
        if !self.unavailable.iter().any(|m| m == member) {
            self.unavailable.push(member.to_string());
        }
    }

    /// The document of `member`'s answer, if any, noting a member that could
    /// not answer or a stale body.
    fn note(
        &mut self,
        member: &crate::models::repository::Repository,
        answer: MemberMetadata,
    ) -> Option<String> {
        match answer {
            MemberMetadata::Doc { xml, stale_since } => {
                self.stale(stale_since);
                Some(xml)
            }
            MemberMetadata::Miss => None,
            MemberMetadata::Unavailable => {
                self.unavailable(&member.key);
                None
            }
        }
    }

    fn is_partial(&self) -> bool {
        !self.unavailable.is_empty()
    }

    /// Whether a merge built under these marks is the complete, fresh answer
    /// and may be kept in `VIRTUAL_MAVEN_METADATA_CACHE`: a merge without an
    /// unavailable member would keep answering without it after the member
    /// is back (#5621), and a stale one would lose its marks (#5616).
    fn cacheable(&self) -> bool {
        self.unavailable.is_empty() && self.stale_since.is_none() && !self.dating
    }

    /// Mark `response`: partial and uncacheable (`X-AK-Partial-Members`,
    /// `Cache-Control: no-store`, `Warning: 199`, no `ETag`), and stale
    /// (`Warning: 110`, `X-AK-Stale-Since`), as the virtual metadata merges
    /// and the remote download path mark theirs.
    fn apply(&self, response: &mut Response) {
        proxy_helpers::PartialMerge::of_members(self.unavailable.iter().map(String::as_str))
            .mark(response);
        // A partial merge's `no-store` (set above) is stricter; keep it.
        if self.dating && !self.is_partial() {
            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-cache"),
            );
        }
        if let Some(since) = self.stale_since {
            use axum::http::HeaderValue;
            let headers = response.headers_mut();
            headers.append(
                axum::http::header::WARNING,
                HeaderValue::from_static(proxy_helpers::STALE_WARNING),
            );
            if let Ok(v) = HeaderValue::from_str(&since.to_rfc3339()) {
                headers.insert(proxy_helpers::STALE_SINCE_HEADER, v);
            }
        }
    }
}

/// The answer of a Virtual metadata merge that found no document (#5621): a
/// retryable 503 (with `Retry-After`) when a member could not answer, since
/// "no such metadata" is then unknowable and Maven/Gradle cache a 404 as "no
/// versions"; the 404 otherwise.
fn virtual_metadata_not_found(member_unavailable: bool) -> Response {
    if member_unavailable {
        proxy_helpers::member_unavailable_response()
    } else {
        AppError::NotFound("Metadata not found".to_string()).into_response()
    }
}

/// The answer for a Maven Virtual metadata merge that is ready to serve
/// (#5777). An unavailable member leaves the merge incomplete: a merged
/// `<versions>` list without it makes Maven pick the wrong `latest`/`release`
/// and resolve a range without its versions. The default keeps #5809's
/// marked, uncacheable partial merge; a virtual that explicitly sets
/// `virtual_member_fallback = strict` gets the retryable 503 instead, as it
/// does for artifact downloads (#5810).
async fn serve_maven_virtual_merge(
    state: &SharedState,
    repo_id: uuid::Uuid,
    xml: Bytes,
    marks: MetadataMarks,
) -> Result<(Bytes, MetadataMarks), Response> {
    if marks.is_partial()
        && proxy_helpers::virtual_member_fallback(&state.db, repo_id)
            .await
            .is_strict()
    {
        return Err(proxy_helpers::member_unavailable_response());
    }
    Ok((xml, marks))
}

/// Fetch a single Remote virtual member's Maven metadata document at `path`
/// from upstream (via the proxy cache), as a UTF-8 string. A non-Remote
/// member or a miss is [`MemberMetadata::Miss`]; a member whose upstream
/// could not answer is [`MemberMetadata::Unavailable`] (#5621), so a merge
/// that finds nothing answers 503 instead of a 404 clients cache, and a merge
/// that finds something is served marked partial.
///
/// Bounded by the virtual member deadline (#4508): a member whose upstream is
/// down used to hold every metadata miss for the upstream client's full
/// timeout, longer than a reverse proxy waits, so clients saw 504 and builds
/// crawled. A member that misses the deadline is
/// [`MemberMetadata::Unavailable`] like any other member that could not
/// answer (#5621): the healthy members' metadata is still served.
///
/// Extracted so the Maven virtual metadata-merge loops can fan out across remote
/// members CONCURRENTLY (#2069): a cold metadata merge then costs the slowest
/// single upstream rather than the sum of every member's round-trip. Member
/// (priority) order is preserved by collecting the per-member futures with
/// `join_all`, so the merge precedence is unchanged.
async fn fetch_remote_member_metadata(
    state: &SharedState,
    member: &crate::models::repository::Repository,
    path: &str,
) -> MemberMetadata {
    if member.repo_type != RepositoryType::Remote {
        return MemberMetadata::Miss;
    }
    let (Some(upstream_url), Some(proxy)) =
        (member.upstream_url.as_deref(), state.proxy_service.as_ref())
    else {
        return MemberMetadata::Miss;
    };
    let fetched = match proxy_helpers::member_metadata_fetch_capped_budgeted(
        proxy,
        member.id,
        &member.key,
        upstream_url,
        path,
        proxy_helpers::LARGE_METADATA_MAX_BYTES,
        RepositoryFormat::Maven,
    )
    .await
    {
        Ok(fetched) => fetched,
        Err(deadline) => {
            proxy_helpers::record_virtual_member_deadline_miss(&member.key, path, deadline);
            return MemberMetadata::Unavailable;
        }
    };
    let (content, stale_since) = match fetched {
        Ok((content, stale_since, _budget_permit)) => (content, stale_since),
        Err(resp) if proxy_helpers::is_member_unavailable_response(&resp) => {
            return MemberMetadata::Unavailable
        }
        Err(_) => return MemberMetadata::Miss,
    };
    match std::str::from_utf8(&content) {
        Ok(xml) => MemberMetadata::Doc {
            xml: xml.to_string(),
            stale_since,
        },
        Err(_) => MemberMetadata::Miss,
    }
}

/// [`fetch_remote_member_metadata`] for a GA-level document, with the
/// member's own age gate applied (#4702): a Virtual lists a young version
/// only from members that would serve it. `probe` as in
/// [`maven_filter_listing`].
async fn fetch_remote_member_metadata_gated(
    state: &SharedState,
    member: &crate::models::repository::Repository,
    path: &str,
    probe: bool,
) -> Result<(MemberMetadata, bool), Response> {
    let (xml, stale_since) = match fetch_remote_member_metadata(state, member, path).await {
        MemberMetadata::Doc { xml, stale_since } => (xml, stale_since),
        // A miss or an unavailable member: nothing to filter.
        other => return Ok((other, false)),
    };
    let (Some(upstream_url), Some(proxy)) = (
        member.upstream_url.as_deref(),
        state.proxy_service.as_deref(),
    ) else {
        return Ok((MemberMetadata::Doc { xml, stale_since }, false));
    };
    let upstream = MavenGateUpstream {
        proxy,
        repo_key: &member.key,
        upstream_url,
    };
    let filtered = maven_filter_listing(
        state,
        maven_member_gate_inputs(member),
        &upstream,
        path,
        Bytes::from(xml),
        probe,
    )
    .await?;
    let doc = match std::str::from_utf8(&filtered.bytes) {
        Ok(xml) => MemberMetadata::Doc {
            xml: xml.to_string(),
            stale_since,
        },
        Err(_) => MemberMetadata::Miss,
    };
    Ok((doc, filtered.dating))
}

/// Read a Local/Staging virtual member's stored metadata document at `path`.
///
/// Tries the member's repo-scoped key first (#2624) — the key embeds the
/// member's repository id, so it is physically owned and needs no catalog
/// attribution gate — then falls back to the legacy flat `maven/{path}` key.
/// On shared cloud namespaces the flat key is served only when the catalog
/// attributes it to the member (#2504, #2574). Scoped to `member.id`, both
/// reads compose with the #1804 member authorization done by the caller.
async fn read_member_stored_metadata(
    state: &SharedState,
    member: &crate::models::repository::Repository,
    path: &str,
) -> Option<String> {
    let member_storage = state.storage_for_repo(&member.storage_location()).ok()?;
    if let Some(scoped_key) = crate::storage::StorageKeyScheme::from_env().scoped_read_key(
        &member.storage_backend,
        "maven",
        member.id,
        path,
    ) {
        if let Ok(content) = member_storage.get(&scoped_key).await {
            if let Ok(s) = std::str::from_utf8(&content) {
                return Some(s.to_string());
            }
        }
    }
    let member_storage_key = format!("maven/{}", path);
    if crate::services::maven_flat_attribution::flat_key_readable(
        &state.db,
        member.id,
        &member.storage_backend,
        &member_storage_key,
    )
    .await
    {
        if let Ok(content) = member_storage.get(&member_storage_key).await {
            return std::str::from_utf8(&content).ok().map(|s| s.to_string());
        }
    }
    None
}

/// The Maven metadata document at `path` for `repo`, with the marks its
/// response must carry ([`MetadataMarks`]): a Remote body served under the
/// `stale-if-error` grace (#5616), a Virtual merge built without a member
/// that could not answer (#5621) or from a stale member body. `probe` is off
/// for a checksum sidecar, see [`maven_filter_listing`].
async fn fetch_maven_metadata_bytes(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    path: &str,
    auth: Option<&AuthExtension>,
    probe: bool,
) -> Result<(Bytes, MetadataMarks), Response> {
    let mut marks = MetadataMarks::default();
    // Remote repos: proxy from upstream. No local storage probe, no dynamic
    // generation — the upstream is the source of truth.
    if repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            let (content, stale_since, _budget_permit) =
                proxy_helpers::proxy_fetch_capped_budgeted_stale(
                    proxy,
                    repo.id,
                    repo_key,
                    upstream_url,
                    path,
                    proxy_helpers::LARGE_METADATA_MAX_BYTES,
                    RepositoryFormat::Maven,
                )
                .await?;
            // #4702: withhold versions the age gate refuses.
            let upstream = MavenGateUpstream {
                proxy,
                repo_key,
                upstream_url,
            };
            marks.stale(stale_since);
            let filtered = maven_filter_listing(
                state,
                proxy_helpers::age_gate_params(repo),
                &upstream,
                path,
                content,
                probe,
            )
            .await?;
            marks.dating |= filtered.dating;
            return Ok((filtered.bytes, marks));
        }
        return Err(AppError::NotFound("Metadata not found".to_string()).into_response());
    }

    // Virtual repos: merge metadata from all members.
    if repo.repo_type == RepositoryType::Virtual {
        let members = proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id).await?;

        // Whether the GA-level merge may be shared through the process-wide
        // cache (#3323). The merge is built from the members THIS caller may
        // read, while `VIRTUAL_MAVEN_METADATA_CACHE` is keyed by
        // `(repo, groupId, artifactId)` only — so with a private member in the
        // set, one caller's merged `<versions>` would otherwise be served to
        // the next caller, anonymous included.
        let merge_cacheable =
            proxy_helpers::virtual_aggregate_cacheable(&state.db, repo.id, true).await;
        // The members that could not answer (#5621), in `marks`: a merge that
        // then finds no document answers 503, not the 404 Maven/Gradle cache,
        // and one that finds a document is served marked partial.

        if let Some((group_id, artifact_id)) = parse_metadata_path(path) {
            // Remote members the GA pass found unavailable in THIS request
            // (#5673). The plugin-prefix pass below fetches the same path
            // from the same upstreams, so asking them again only doubles the
            // outage latency (2x the connect timeout) before the 503.
            let mut unavailable_members: std::collections::HashSet<uuid::Uuid> =
                std::collections::HashSet::new();
            let cache_key: VirtualMetadataCacheKey =
                (repo.id, group_id.clone(), artifact_id.clone());
            // Before the members' gate state is read (#6345).
            let merge_epoch = virtual_metadata_epoch();

            // Consult the GA-level merge cache before iterating members (#2302).
            // A hit — including a definitive `Some(None)` empty-merge — skips the
            // fan-out entirely; a miss runs the merge below and stores its result.
            let cached_merge = if merge_cacheable {
                VIRTUAL_MAVEN_METADATA_CACHE.get(&cache_key).await
            } else {
                None
            };
            let ga_merge: Option<Bytes> = match cached_merge {
                Some(cached) => cached,
                None => {
                    let mut all_versions: Vec<String> = Vec::new();
                    // Newest `<lastUpdated>` reported by any member. Reused for the
                    // merged body so it is byte-identical across the separate metadata
                    // and checksum requests (#1922) instead of a per-request wall clock.
                    let mut max_last_updated: Option<String> = None;

                    // Fan out across members CONCURRENTLY (#2069) in priority-order
                    // batches of at most `MAX_VIRTUAL_FANOUT`: Remote members proxy their
                    // metadata from upstream, Local/Staging members generate it from
                    // artifact rows. Batching bounds concurrent upstream connections;
                    // `join_all` preserves within-batch (member) order.
                    for chunk in members.chunks(proxy_helpers::MAX_VIRTUAL_FANOUT) {
                        let member_docs =
                            futures::future::join_all(chunk.iter().map(|member| async {
                                if member.repo_type == RepositoryType::Remote {
                                    // #4702: each Remote member's own age gate.
                                    fetch_remote_member_metadata_gated(state, member, path, probe)
                                        .await
                                } else {
                                    Ok((
                                        MemberMetadata::from_doc(
                                            generate_metadata_for_artifact(
                                                &state.db,
                                                member.id,
                                                &group_id,
                                                &artifact_id,
                                                HeldRows::Listed,
                                            )
                                            .await
                                            .ok(),
                                        ),
                                        false,
                                    ))
                                }
                            }))
                            .await;
                        // A member that missed the deadline is unavailable
                        // like any other that could not answer (#5621); only
                        // the age-gate filter can fail the merge here.
                        let member_docs = member_docs.into_iter().collect::<Result<Vec<_>, _>>()?;
                        for (member, (doc, dating)) in chunk.iter().zip(member_docs) {
                            marks.dating |= dating;
                            if doc == MemberMetadata::Unavailable {
                                unavailable_members.insert(member.id);
                            }
                            let Some(xml) = marks.note(member, doc) else {
                                continue;
                            };
                            if let Some(ts) =
                                crate::formats::maven::parse_metadata_last_updated(&xml)
                            {
                                if max_last_updated.as_deref() < Some(ts.as_str()) {
                                    max_last_updated = Some(ts);
                                }
                            }
                            if let Some((_, _, versions)) =
                                crate::formats::maven::parse_metadata_versions(&xml)
                            {
                                all_versions.extend(versions);
                            }
                        }
                    }

                    let merged = if all_versions.is_empty() {
                        None
                    } else {
                        all_versions.sort();
                        all_versions.dedup();

                        use crate::formats::maven_version;
                        let sorted = maven_version::sort_maven_versions(&all_versions);
                        let latest = sorted.last().unwrap().clone();
                        let release = maven_version::latest_release(&sorted).cloned();

                        // Reuse the newest member `<lastUpdated>` so the merged body is
                        // reproducible across the separate metadata and checksum
                        // requests (#1922); fall back to wall clock only if no member
                        // reported one (e.g. all-remote members omitting the element).
                        let last_updated = max_last_updated.unwrap_or_else(|| {
                            chrono::Utc::now().format("%Y%m%d%H%M%S").to_string()
                        });
                        let xml = generate_metadata_xml(
                            &group_id,
                            &artifact_id,
                            &sorted,
                            &latest,
                            release.as_deref(),
                            &last_updated,
                        );
                        Some(Bytes::from(xml))
                    };

                    // A merge built without a member that could not answer is
                    // not the complete answer (#5621): caching it would keep
                    // answering without that member's versions (or with "no
                    // versions") for 60 s after the member is back. A merge
                    // from a stale member body is not kept either (#5616).
                    // Nor a checksum request's merge, which dated nothing
                    // (#6284).
                    if probe && merge_cacheable && marks.cacheable() {
                        keep_virtual_metadata_merge(cache_key, merged.clone(), merge_epoch).await;
                    }
                    merged
                }
            };

            if let Some(xml) = ga_merge {
                return serve_maven_virtual_merge(state, repo.id, xml, marks).await;
            }

            // Group-level plugin-prefix metadata (#1595). A path like
            // `org/apache/maven/plugins/maven-metadata.xml` matches
            // parse_metadata_path but carries <plugins> entries instead of a
            // <versions> block. Collect each member's plugin-prefix metadata
            // and serve the union of <plugin> entries deduped by <prefix>.
            // Fan out across members CONCURRENTLY (#2069) in priority-order
            // batches of at most `MAX_VIRTUAL_FANOUT`, preserving member order so
            // the prefix-dedup precedence is unchanged and bounding concurrent
            // upstream connections. Remote members fetch from upstream;
            // Local/Staging members read their stored metadata file.
            let mut member_docs: Vec<String> = Vec::new();
            for chunk in members.chunks(proxy_helpers::MAX_VIRTUAL_FANOUT) {
                let batch = futures::future::join_all(chunk.iter().map(|member| async {
                    // Stored-document read: repo-scoped key first, then the
                    // attribution-gated legacy flat key (#2624, #2504, #2574);
                    // see `read_member_stored_metadata`.
                    if unavailable_members.contains(&member.id) {
                        // Already unavailable this request (#5673); the GA
                        // pass recorded it in `marks`.
                        MemberMetadata::Unavailable
                    } else if member.repo_type == RepositoryType::Remote {
                        fetch_remote_member_metadata(state, member, path).await
                    } else {
                        MemberMetadata::from_doc(
                            read_member_stored_metadata(state, member, path).await,
                        )
                    }
                }))
                .await;
                for (member, doc) in chunk.iter().zip(batch) {
                    member_docs.extend(marks.note(member, doc));
                }
            }

            if let Some(xml) = crate::formats::maven::merge_plugin_prefix_metadata(&member_docs) {
                return serve_maven_virtual_merge(state, repo.id, Bytes::from(xml), marks).await;
            }
        }

        // Virtual repo: SNAPSHOT version-level metadata (#839).
        // parse_metadata_path returns None for `g/a/v-SNAPSHOT/maven-metadata.xml`
        // paths, so handle those separately.
        if let Some((group_id, artifact_id, version)) = parse_snapshot_metadata_path(path) {
            // Fan out across members CONCURRENTLY (#2069) in priority-order
            // batches of at most `MAX_VIRTUAL_FANOUT`, preserving member order
            // and bounding concurrent upstream connections. Remote members proxy
            // snapshot metadata from upstream; Local/Staging members answer
            // from their artifact rows, as their own route does (#6974).
            let mut all_entries: Vec<SnapshotEntry> = Vec::new();
            for chunk in members.chunks(proxy_helpers::MAX_VIRTUAL_FANOUT) {
                let per_member = futures::future::join_all(chunk.iter().map(|member| async {
                    let mut entries: Vec<SnapshotEntry> = Vec::new();
                    let mut answer = MemberMetadata::Miss;
                    if member.repo_type == RepositoryType::Remote {
                        answer = fetch_remote_member_metadata(state, member, path).await;
                        if let MemberMetadata::Doc { xml, .. } = &answer {
                            entries.extend(parse_snapshot_versions_xml(xml));
                        }
                    } else {
                        entries.extend(
                            collect_snapshot_entries(
                                &state.db,
                                member.id,
                                &group_id,
                                &artifact_id,
                                &version,
                            )
                            .await
                            .unwrap_or_default(),
                        );
                    }
                    (entries, answer)
                }))
                .await;
                for (member, (entries, answer)) in chunk.iter().zip(per_member) {
                    // Notes an unavailable member or a stale body (#5621,
                    // #5616); the entries were parsed above.
                    let _ = marks.note(member, answer);
                    all_entries.extend(entries);
                }
            }

            if !all_entries.is_empty() {
                if let Some(xml) =
                    generate_snapshot_metadata_xml(&group_id, &artifact_id, &version, &all_entries)
                {
                    return serve_maven_virtual_merge(state, repo.id, Bytes::from(xml), marks)
                        .await;
                }
            }
        }

        return Err(virtual_metadata_not_found(marks.is_partial()));
    }

    // Local/Staging repos. A version index this handler can generate (the GA
    // document and a SNAPSHOT version's) comes from the live artifact rows
    // only. The copy `mvn deploy` stores is the client's rewrite of the index
    // it read before its own deploy, so a delete or another deploy in between
    // is lost from it for good (#6974).
    let mut generated_index = false;
    if let Some((group_id, artifact_id)) = parse_metadata_path(path) {
        generated_index = true;
        match generate_metadata_for_artifact(
            &state.db,
            repo.id,
            &group_id,
            &artifact_id,
            HeldRows::LeftOut,
        )
        .await
        {
            Ok(xml) => return Ok((Bytes::from(xml), marks)),
            Err(response) if response.status() != StatusCode::NOT_FOUND => return Err(response),
            Err(_) => {}
        }
    }

    if let Some((group_id, artifact_id, version)) = parse_snapshot_metadata_path(path) {
        generated_index = true;
        let entries =
            collect_snapshot_entries(&state.db, repo.id, &group_id, &artifact_id, &version)
                .await
                .map_err(|e| metadata_cache_error_response(&format!("db error: {e}")))?;
        if let Some(xml) =
            generate_snapshot_metadata_xml(&group_id, &artifact_id, &version, &entries)
        {
            return Ok((Bytes::from(xml), marks));
        }
    }

    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;

    // The stored maven-metadata.xml read fetches a bare `maven/<path>` key with
    // no artifact row scoped to the caller's repository. On repo-isolated
    // (filesystem) backends that is always sound; on shared cloud namespaces the
    // same key could hold a *different* repository's metadata, so the stored
    // document is served only when the catalog attributes the key to this
    // repository (#2504, #2574), while foreign/unattributed keys fall through.
    // Repo-scoped candidate first (#2624): the key embeds this repository's
    // id, so no attribution gate is needed for it.
    let mut stored = None;
    if let Some(scoped_key) = crate::storage::StorageKeyScheme::from_env().scoped_read_key(
        &repo.storage_backend,
        "maven",
        repo.id,
        path,
    ) {
        stored = storage.get(&scoped_key).await.ok();
    }
    let meta_storage_key = format!("maven/{}", path);
    if stored.is_none()
        && crate::services::maven_flat_attribution::flat_key_readable(
            &state.db,
            repo.id,
            &repo.storage_backend,
            &meta_storage_key,
        )
        .await
    {
        stored = storage.get(&meta_storage_key).await.ok();
    }
    // What is left at a generated index's path is served only when it lists
    // no versions: a group-level plugin-prefix document (#1595, #4916).
    if let Some(content) = stored {
        if !generated_index || !metadata_declares_versions(&String::from_utf8_lossy(&content)) {
            return Ok((content, marks));
        }
    }

    Err(AppError::NotFound("Metadata not found".to_string()).into_response())
}

const MAVEN_PREFIXES_PATH: &str = ".meta/prefixes.txt";

/// Fetch and parse one virtual member's `.meta/prefixes.txt`.
///
/// `Ok(lines)`: member answered with a valid `2.0` body.
/// `Err`: the union cannot be completed. That is the member having no
/// upstream/proxy configured, answering 404, timing out, answering 5xx or
/// non-UTF8, or carrying the upstream's own `@ unsupported` marker (RRF's "I
/// can't answer", not "I have nothing" — #3382 findings 2 and 10). A 404 is
/// included because a Remote that publishes no prefix file can serve ANY
/// groupId: its contribution is unknowable, not empty, and merging the other
/// members alone would publish an allowlist that denies everything behind it
/// (#5743). In every case the caller must bail rather than publish a partial
/// union.
///
/// Caps the buffer at [`proxy_helpers::DEFAULT_METADATA_MAX_BYTES`] (8 MiB),
/// not the artifact-sized [`proxy_helpers::LARGE_METADATA_MAX_BYTES`] (128
/// MiB) `fetch_remote_member_metadata` uses: this file is a small text
/// index, not an artifact (finding 10).
async fn fetch_remote_member_prefixes(
    state: &SharedState,
    member: &crate::models::repository::Repository,
) -> Result<Vec<String>, Response> {
    let unavailable =
        || AppError::NotFound("Prefix file not available".to_string()).into_response();
    let upstream_url = member.upstream_url.as_deref().ok_or_else(unavailable)?;
    let proxy = state.proxy_service.as_ref().ok_or_else(unavailable)?;
    // Bounded by the virtual member deadline like the metadata merge (#4508).
    let fetched = proxy_helpers::member_metadata_fetch_capped_budgeted(
        proxy,
        member.id,
        &member.key,
        upstream_url,
        MAVEN_PREFIXES_PATH,
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        RepositoryFormat::Maven,
    )
    .await
    .map_err(|deadline| {
        proxy_helpers::virtual_member_deadline_response(&member.key, MAVEN_PREFIXES_PATH, deadline)
    })?;
    match fetched {
        Ok((content, _, _permit)) => {
            let text = std::str::from_utf8(&content).map_err(|_| unavailable())?;
            parse_member_prefixes_body(text).ok_or_else(unavailable)
        }
        // A 404 used to read as "contributes nothing". It does not: bail with
        // the member's response, exactly like any other member failure, so the
        // virtual answers 404 and Maven Resolver does not filter (#5743).
        Err(resp) => Err(resp),
    }
}

/// Upstream `PrefixesSource.Parser`'s accepted first lines. A body whose
/// first line is none of these is not a prefix file at all, and upstream
/// rejects it outright (`PrefixesSource.java:102-105`).
const MAVEN_PREFIX_MAGIC: &str = "## repository-prefixes/2.0";
const MAVEN_PREFIX_LEGACY_MAGIC: &str = "# Prefix file generated by Sonatype Nexus";
/// The format's own "I cannot answer" marker. Upstream aborts if it appears
/// on ANY line, not just the first (`PrefixesSource.java:107-112`).
const MAVEN_PREFIX_UNSUPPORTED: &str = "@ unsupported";

/// Parse a member's `.meta/prefixes.txt` body the way upstream's
/// `PrefixesSource.Parser` does: `Some(lines)` only when the body really is a
/// prefix file that declares itself usable, `None` when upstream would call
/// it `invalid(...)` and abstain.
///
/// The magic check is what stops a soft-404 (an upstream answering `200` with
/// an HTML error page) from parsing to zero `/` lines and being merged as a
/// CONFIRMED-EMPTY member — round-1 finding 2's partial union reached through
/// a body instead of a status (#3382 round 2). `@ unsupported` is checked on
/// every line for the same reason: a body that says it cannot answer must
/// bail the merge, not contribute nothing to it.
fn parse_member_prefixes_body(text: &str) -> Option<Vec<String>> {
    let first = text.lines().next().unwrap_or_default();
    if first != MAVEN_PREFIX_MAGIC
        && first != MAVEN_PREFIX_LEGACY_MAGIC
        && first != MAVEN_PREFIX_UNSUPPORTED
    {
        return None;
    }
    if text.lines().any(|l| l.trim() == MAVEN_PREFIX_UNSUPPORTED) {
        return None;
    }
    Some(parse_prefixes_lines(text))
}

/// Parse a fetched `.meta/prefixes.txt` body into its `/group/path` lines,
/// dropping the `## repository-prefixes/2.0` header/comment lines.
fn parse_prefixes_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| l.starts_with('/'))
        .map(str::to_string)
        .collect()
}

/// The three ways [`fetch_maven_prefixes_bytes_uncached`] fails.
enum PrefixesError {
    /// Locally-decided "no complete answer" (unknown repo_type, or the
    /// fail-closed Virtual-member guard), or a complete set that is empty
    /// (#5668). A Remote member that cannot answer — including one whose
    /// upstream answers 404 (#5743) — passes its own `Response` through as
    /// `Proxied` instead, so it is not cached. Cacheable: a publish
    /// invalidates the entry.
    NotFound(String),
    /// A DB error from `collect_local_group_prefixes`. `sqlx::Error` isn't
    /// `Clone`, so it's stringified at the call site — the same information
    /// `map_db_err` would derive from it via `Display` anyway. NOT cacheable:
    /// it reflects transient pool/connection state, so pinning it would turn
    /// one pool timeout into a full TTL of 503s for the repository (#3382
    /// round 2); the sibling `MAVEN_METADATA_CACHE.try_get_with` likewise
    /// never caches a load error.
    Db(String),
    /// Already a fully-formed `Response` from a shared helper
    /// (`authorized_virtual_members`'s `map_db_err`/503 shape,
    /// `fetch_remote_member_prefixes`'s `Err` passthrough). Reflects
    /// transient upstream/auth state, not a locally-decided outcome — must
    /// NOT be cached (and `Response` isn't `Clone` anyway).
    Proxied(Response),
}

/// The subset of [`PrefixesError`] outcomes that ARE safe to share
/// process-wide through [`MAVEN_PREFIXES_CACHE`] — excludes `Proxied` and
/// `Db`, both because a transient upstream/auth/pool failure should be
/// retried on the very next request rather than pinned into the 60s window,
/// and (for `Proxied`) because a `Response` isn't `Clone`.
#[derive(Clone)]
enum CachedPrefixes {
    Ok(Bytes),
    NotFound(String),
}

impl CachedPrefixes {
    fn into_result(self) -> Result<Bytes, Response> {
        match self {
            CachedPrefixes::Ok(b) => Ok(b),
            CachedPrefixes::NotFound(msg) => Err(AppError::NotFound(msg).into_response()),
        }
    }
}

const MAVEN_PREFIXES_CACHE_TTL: Duration = Duration::from_secs(60);
const MAVEN_PREFIXES_CACHE_CAPACITY: u64 = 4_000;

/// Cache for a repository's generated/merged `.meta/prefixes.txt` (#3382
/// review finding 6). Keyed by repo id alone (not GA like
/// `MAVEN_METADATA_CACHE`): the file enumerates the WHOLE repo, so any new
/// groupId invalidates the one entry regardless of which artifact introduced
/// it. Without this, every GET re-runs `collect_local_group_prefixes` (or,
/// for a virtual, fans that out across every member) even though the
/// resolver-side consumer fetches this file at most once per build.
static MAVEN_PREFIXES_CACHE: Lazy<MokaCache<Uuid, Arc<CachedPrefixes>>> = Lazy::new(|| {
    MokaCache::builder()
        .max_capacity(MAVEN_PREFIXES_CACHE_CAPACITY)
        .time_to_live(MAVEN_PREFIXES_CACHE_TTL)
        .build()
});

/// Invalidate the cached `.meta/prefixes.txt` for one repository. Called
/// alongside `invalidate_maven_metadata_cache` at both its call sites (deploy
/// and stored-metadata clear), since either can introduce or remove a
/// groupId.
pub async fn invalidate_maven_prefixes_cache(repo_id: Uuid) {
    MAVEN_PREFIXES_CACHE.invalidate(&repo_id).await;
}

/// Fetch/generate a repository's `.meta/prefixes.txt`, through
/// [`MAVEN_PREFIXES_CACHE`] when the result is caller-independent.
async fn fetch_maven_prefixes_bytes(
    state: &SharedState,
    repo: &RepoInfo,
    auth: Option<&AuthExtension>,
) -> Result<Bytes, Response> {
    let cacheable = proxy_helpers::virtual_aggregate_cacheable(
        &state.db,
        repo.id,
        RepositoryType::from_db_str(&repo.repo_type) == Some(RepositoryType::Virtual),
    )
    .await;

    if cacheable {
        if let Some(cached) = MAVEN_PREFIXES_CACHE.get(&repo.id).await {
            return (*cached).clone().into_result();
        }
    }

    match fetch_maven_prefixes_bytes_uncached(state, repo, auth).await {
        Ok(bytes) => {
            if cacheable {
                MAVEN_PREFIXES_CACHE
                    .insert(repo.id, Arc::new(CachedPrefixes::Ok(bytes.clone())))
                    .await;
            }
            Ok(bytes)
        }
        Err(PrefixesError::NotFound(msg)) => {
            if cacheable {
                MAVEN_PREFIXES_CACHE
                    .insert(repo.id, Arc::new(CachedPrefixes::NotFound(msg.clone())))
                    .await;
            }
            Err(AppError::NotFound(msg).into_response())
        }
        // Never cached: see `PrefixesError::Db`.
        Err(PrefixesError::Db(msg)) => Err(map_db_err(msg)),
        Err(PrefixesError::Proxied(resp)) => Err(resp),
    }
}

/// Remote repos proxy the file from upstream verbatim; Virtual repos merge
/// the union of members' prefixes (Local/Staging members generated from
/// stored groupIds, Remote members proxied) and refuse to publish a partial
/// union (#3382 review findings 2/3); Local/Staging repos generate it from
/// their own stored groupIds. A Remote member that publishes no prefix file
/// can serve any groupId, so its absence makes the union unknowable too and
/// the virtual bails rather than list the other members alone (#5743). An
/// unrecognized `repo_type` fails closed (finding 4) instead of falling
/// through to the hosted generator. A COMPLETE-but-empty set (a hosted repo
/// with no artifacts yet, or a virtual whose members all confirmably
/// contributed nothing) is 404 as well, since a header-only file denies every
/// path (#5668); see [`prefixes_or_not_published`].
async fn fetch_maven_prefixes_bytes_uncached(
    state: &SharedState,
    repo: &RepoInfo,
    auth: Option<&AuthExtension>,
) -> Result<Bytes, PrefixesError> {
    match RepositoryType::from_db_str(&repo.repo_type) {
        Some(RepositoryType::Remote) => {
            if let (Some(ref upstream_url), Some(ref proxy)) =
                (&repo.upstream_url, &state.proxy_service)
            {
                let (content, _, _permit) = proxy_helpers::proxy_fetch_capped_budgeted(
                    proxy,
                    repo.id,
                    &repo.key,
                    upstream_url,
                    MAVEN_PREFIXES_PATH,
                    proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
                    RepositoryFormat::Maven,
                )
                .await
                .map_err(PrefixesError::Proxied)?;
                return Ok(content);
            }
            Err(PrefixesError::NotFound(
                "Prefix file not available".to_string(),
            ))
        }
        Some(RepositoryType::Virtual) => {
            let members = proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id)
                .await
                .map_err(PrefixesError::Proxied)?;

            let mut prefixes: Vec<String> = Vec::new();
            for chunk in members.chunks(proxy_helpers::MAX_VIRTUAL_FANOUT) {
                let batch = futures::future::join_all(chunk.iter().map(|member| async {
                    match member.repo_type {
                        RepositoryType::Remote => fetch_remote_member_prefixes(state, member)
                            .await
                            .map_err(PrefixesError::Proxied),
                        // A Virtual member owns no artifacts of its own, so
                        // the hosted generator would report it as
                        // CONFIRMED-EMPTY and the group would publish an
                        // allowlist missing everything behind it — the
                        // spurious file #3383 forbids. Post-#3840 the member
                        // walk is recursive and leaf-only, so this arm is
                        // unreachable in practice; it stays as a fail-closed
                        // guard — if a virtual row ever reached this loop the
                        // union would be unknowable and must bail (the same
                        // as an unreachable Remote member), never report
                        // confirmed-empty.
                        RepositoryType::Virtual => Err(PrefixesError::NotFound(
                            "Prefix file not available".to_string(),
                        )),
                        _ => collect_local_group_prefixes(&state.db, member.id)
                            .await
                            .map_err(|e| PrefixesError::Db(e.to_string())),
                    }
                }))
                .await;
                for result in batch {
                    // A member that could not answer (unknown/timeout/5xx/
                    // `@ unsupported`/404) already returned `Err` above and
                    // bailed the whole merge via `?` — this loop only ever
                    // sees members that confirmed their contribution,
                    // including a hosted member that confirmed it has none,
                    // so an empty `prefixes` here means the union is COMPLETE
                    // and genuinely has nothing, not that it's incomplete.
                    prefixes.extend(result?);
                }
            }
            // A complete-but-empty union is 404 too (#5668): a header-only
            // file is an allowlist with nothing on it, see
            // `prefixes_or_not_published`.
            prefixes_or_not_published(prefixes)
        }
        Some(RepositoryType::Local) | Some(RepositoryType::Staging) => {
            let prefixes = collect_local_group_prefixes(&state.db, repo.id)
                .await
                .map_err(|e| PrefixesError::Db(e.to_string()))?;
            // A hosted repo's set is always complete (there's no "unknown
            // member" case), but an empty one is still 404 (#5668).
            prefixes_or_not_published(prefixes)
        }
        None => Err(PrefixesError::NotFound(
            "Repository type not recognized".to_string(),
        )),
    }
}

/// The prefix file for a COMPLETE set of group prefixes, or 404 when the set
/// is empty (#5668).
///
/// Maven Resolver reads a prefix file as an allowlist: a header-only file
/// ("Loaded 0 auto-discovered prefixes") denies every path, so a client that
/// fetched it from a new, empty repository then refused to read the
/// SNAPSHOT `maven-metadata.xml` it had just deployed ("the prefixes file
/// appears stale") and restarted the build number at 1 on every deploy. It
/// also keeps the file for a day. A 404 is the "no prefix file" answer: the
/// client does not filter this repository, which is right until a groupId
/// exists. The first publish invalidates [`MAVEN_PREFIXES_CACHE`], so the
/// next GET serves the real file.
fn prefixes_or_not_published(prefixes: Vec<String>) -> Result<Bytes, PrefixesError> {
    let file = MavenHandler::generate_prefixes_txt(prefixes);
    if parse_prefixes_lines(&file).is_empty() {
        return Err(PrefixesError::NotFound(
            "No prefix file: the repository has no groupIds yet".to_string(),
        ));
    }
    Ok(Bytes::from(file))
}

/// [`fetch_maven_prefixes_bytes`] for the GET handler: a 404 carries
/// `Cache-Control: no-store` so neither a client nor a shared cache keeps
/// "no prefix file" past the first publish (#5668).
async fn serve_maven_prefixes_bytes(
    state: &SharedState,
    repo: &RepoInfo,
    auth: Option<&AuthExtension>,
) -> Result<Bytes, Response> {
    fetch_maven_prefixes_bytes(state, repo, auth)
        .await
        .map_err(|mut resp| {
            if resp.status() == StatusCode::NOT_FOUND {
                resp.headers_mut().insert(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                );
            }
            resp
        })
}

/// Distinct groupIds stored in `repo_id`, rendered as prefix paths
/// (e.g. `com.example` -> `/com/example`).
///
/// Sourced from `artifacts.path` rather than the `packages` catalog: the
/// catalog is written by the upload handler
/// (`PackageService::try_create_or_update_from_artifact`) but NOT by
/// `promote_artifact`/`promote_artifacts_bulk`, which insert into `artifacts`
/// only. Reading the catalog therefore omits every promoted artifact, and an
/// omission here is a DENIAL: Resolver loads the file as authoritative and
/// stops asking the repository for that groupId, so a Staging -> Release
/// promotion would land an artifact unresolvable through the very repository
/// it was promoted into while a direct GET still worked (#3382 round-2
/// blocker). `artifacts` is the one table every write path populates, and its
/// `is_deleted` tombstone is honoured for free — no code ever deletes a
/// `packages` row, so the catalog also over-advertised deleted groupIds.
///
/// A Maven artifact path is `<group path>/<artifactId>/<version>/<file>`, so
/// the group path is everything but the last three segments; the `~` guard
/// skips anything shorter, which cannot be a GAV (the optional leading `/`
/// mirrors the defensive `trim_start_matches('/')` the coordinate parsers
/// apply to the same extractor-supplied value). `maven-metadata.xml` and
/// checksum sidecars are row-less puts (see the upload handler) and so never
/// appear here, which matters: a GA-level `maven-metadata.xml` has one segment
/// too few and would collapse `/com/acme` to `/com`.
///
/// Served by `idx_artifacts_repo_path_pattern` (migration 110). This is one row per
/// artifact file rather than one per component, but it stays an index scan
/// with no `artifact_metadata` jsonb probe, and the result is cached for 60s
/// by [`MAVEN_PREFIXES_CACHE`].
async fn collect_local_group_prefixes(
    db: &PgPool,
    repo_id: Uuid,
) -> Result<Vec<String>, sqlx::Error> {
    use sqlx::Row;
    let rows = sqlx::query(
        r#"
        SELECT DISTINCT regexp_replace(path, '/[^/]+/[^/]+/[^/]+$', '') AS group_path
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND path ~ '^/?[^/]+/[^/]+/[^/]+/[^/]+'
        "#,
    )
    .bind(repo_id)
    .fetch_all(db)
    .await?;

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            row.try_get::<Option<String>, _>("group_path")
                .ok()
                .flatten()
        })
        .map(|g| format!("/{}", g.trim_start_matches('/')))
        .collect())
}

/// The plain-text error the metadata cache's load failure becomes. The
/// cache surfaces the sqlx error as `Arc<String>`; the status still sheds a
/// saturated pool to 503 (#2083) and the body is the stable text, never the
/// driver's (#3667). An unreachable database is a 503 too, and every 503
/// carries `Retry-After` (#4765).
fn metadata_cache_error_response(err: &str) -> Response {
    crate::api::handlers::with_retry_after_on_503(
        (
            crate::api::handlers::db_status(err),
            crate::api::handlers::db_err_message(err),
        )
            .into_response(),
    )
}

/// The generated `maven-metadata.xml` of one artifact in one repository. The
/// merge of a Virtual asks for the `held` versions too: `latest`, `release`
/// and a version range would otherwise move to another member's version.
async fn generate_metadata_for_artifact(
    db: &PgPool,
    repo_id: uuid::Uuid,
    group_id: &str,
    artifact_id: &str,
    held: HeldRows,
) -> Result<String, Response> {
    let entry = MAVEN_METADATA_CACHE
        .try_get_with(
            (repo_id, group_id.to_string(), artifact_id.to_string()),
            load_maven_metadata_entry(db, repo_id, group_id, artifact_id),
        )
        .await
        .map_err(|err: Arc<String>| metadata_cache_error_response(&err))?;

    let mut versions = entry.versions.clone();
    if held == HeldRows::LeftOut {
        versions.retain(|version| !entry.held.contains(version));
    }
    if versions.is_empty() {
        return Err(AppError::NotFound("No versions found".to_string()).into_response());
    }

    use crate::formats::maven_version;

    let sorted = maven_version::sort_maven_versions(&versions);
    let latest = sorted.last().unwrap().clone();
    let release = maven_version::latest_release(&sorted).cloned();
    let last_updated = entry
        .last_updated_at
        .map(|dt| dt.format("%Y%m%d%H%M%S").to_string())
        .unwrap_or_else(|| chrono::Utc::now().format("%Y%m%d%H%M%S").to_string());

    Ok(generate_metadata_xml(
        group_id,
        artifact_id,
        &sorted,
        &latest,
        release.as_deref(),
        &last_updated,
    ))
}

/// Load `(versions, max(updated_at))` for one GAV. Two queries — both served
/// by `idx_artifact_metadata_maven_gav` (#2079) — so a Hosted repo's
/// `maven-metadata.xml` response stabilizes `<lastUpdated>` across requests
/// instead of always reporting `Utc::now()` like the previous handler did.
async fn load_maven_metadata_entry(
    db: &PgPool,
    repo_id: Uuid,
    group_id: &str,
    artifact_id: &str,
) -> Result<Arc<MavenMetadataCacheEntry>, String> {
    use sqlx::Row;

    let (held_files, held_versions) = held_version_files(db, repo_id, group_id, artifact_id)
        .await
        .map_err(|e| format!("db error: {}", e))?;

    let rows: Vec<(String, bool)> = sqlx::query_as(
        r#"
        SELECT a.version, BOOL_AND(a.id = ANY($4) OR a.version = ANY($5))
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'maven'
          AND am.metadata->>'groupId' = $2
          AND am.metadata->>'artifactId' = $3
          AND a.version IS NOT NULL
        GROUP BY a.version
        "#,
    )
    .bind(repo_id)
    .bind(group_id)
    .bind(artifact_id)
    .bind(&held_files)
    .bind(&held_versions)
    .fetch_all(db)
    .await
    .map_err(|e| format!("db error: {}", e))?;
    let held = rows
        .iter()
        .filter(|(_, held)| *held)
        .map(|(version, _)| version.clone())
        .collect();
    let versions = rows.into_iter().map(|(version, _)| version).collect();

    let last_updated_at: Option<chrono::DateTime<chrono::Utc>> = sqlx::query(
        r#"
        SELECT MAX(a.updated_at)
        FROM artifacts a
        JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND am.format = 'maven'
          AND am.metadata->>'groupId' = $2
          AND am.metadata->>'artifactId' = $3
          AND a.version IS NOT NULL
        "#,
    )
    .bind(repo_id)
    .bind(group_id)
    .bind(artifact_id)
    .fetch_one(db)
    .await
    .map_err(|e| format!("db error: {}", e))?
    .try_get("max")
    .ok()
    .flatten();

    Ok(Arc::new(MavenMetadataCacheEntry {
        versions,
        held,
        last_updated_at,
    }))
}

/// What a hold leaves out of an artifact's version list: the ids of the held
/// files, and the release versions that are left out whole.
///
/// A version is one row per file. A release is left out when its main file or
/// its POM (`<artifactId>-<version>.<extension>`) is held, because a build
/// cannot do without them. A SNAPSHOT version also holds older builds, so it
/// is left out only when every file of it is held, which the ids decide.
///
/// The files are found by path, not by their Maven metadata: a row an older
/// release wrote can lack the metadata while its version is listed through
/// another file.
async fn held_version_files(
    db: &PgPool,
    repo_id: Uuid,
    group_id: &str,
    artifact_id: &str,
) -> Result<(Vec<Uuid>, Vec<String>), sqlx::Error> {
    type HeldRow = (
        Uuid,
        String,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
    );

    let directory = format!("{}/{artifact_id}/", group_id.replace('.', "/"));
    let rows: Vec<HeldRow> = sqlx::query_as(concat!(
        "SELECT a.id, a.path, a.quarantine_status, a.quarantine_until FROM artifacts a \
         WHERE a.repository_id = $1 AND a.is_deleted = false \
           AND (a.path LIKE $2 ESCAPE '\\' OR a.path LIKE '/' || $2 ESCAPE '\\') AND ",
        crate::services::index_time::pending_row_held_sql!("a"),
    ))
    .bind(repo_id)
    .bind(format!("{}%", escape_like_literal(&directory)))
    .fetch_all(db)
    .await?;

    let now = chrono::Utc::now();
    let mut ids = Vec::new();
    let mut versions = Vec::new();
    for (id, path, status, until) in rows {
        if crate::services::quarantine_service::check_download_allowed(
            status.as_deref(),
            until,
            now,
        )
        .is_ok()
        {
            continue;
        }
        ids.push(id);
        let Some((version, file)) = path
            .trim_start_matches('/')
            .strip_prefix(&directory)
            .and_then(|rest| rest.split_once('/'))
        else {
            continue;
        };
        if !version.ends_with("-SNAPSHOT") && file.starts_with(&format!("{artifact_id}-{version}."))
        {
            versions.push(version.to_string());
        }
    }
    Ok((ids, versions))
}

/// Whether `repository_id` holds a soft-deleted `artifacts` row at `path`.
///
/// The legacy flat-key fallbacks read a bare `maven/{path}` object when no
/// LIVE row describes the path. That is meant for pre-catalog data. A
/// soft-deleted row is different: the artifact was withdrawn and its bytes
/// remain in storage only for the trash/restore window, so serving them would
/// resurrect the deletion until the purge (#5773). Filesystem backends made
/// that reachable for every reader — `flat_key_readable` short-circuits to
/// `true` there — and on cloud backends a soft-deleted key stays attributed
/// to its repository.
///
/// A query failure reports `true` (fail closed), like `flat_key_readable`, so
/// an unreadable catalog never re-exposes withdrawn bytes.
async fn soft_deleted_row_exists(db: &PgPool, repository_id: Uuid, path: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS ( \
           SELECT 1 FROM artifacts \
           WHERE repository_id = $1 AND path = $2 AND is_deleted = true \
         )",
    )
    .bind(repository_id)
    .bind(path)
    .fetch_one(db)
    .await
    .unwrap_or(true)
}

async fn serve_artifact(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    path: &str,
    auth: Option<&AuthExtension>,
    request_headers: &HeaderMap,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    // Only a HOSTED repo owns rows in the `artifacts` table. Remote (proxy)
    // repos never persist them: the proxy cache writes to the package catalog +
    // filesystem only (guarded by
    // `test_cache_artifact_does_not_insert_into_artifacts_table`, #1278).
    // Virtual repos own no bytes at all -- every write seam refuses them
    // (`reject_write_if_not_hosted`) and promotion refuses them as a target --
    // and they serve through the member walk below. So for both, the exact-path
    // lookup and the SNAPSHOT resolution under it can only miss. Skipping those
    // 1-2 DB acquires is what takes the per-request pool pressure off the
    // proxied and aggregated artifact-GET hot paths. Same rule, and the same
    // two repo types, that `checksum_compute_eligible` (#1599) already applies
    // to the `.md5`/`.sha1` route for exactly this reason.
    let artifact = if repo.repo_type == RepositoryType::Local
        || repo.repo_type == RepositoryType::Staging
    {
        // NOTE: the SQL string keeps its original 8-space indentation (not the
        // block's) so the compile-time-checked query text matches the committed
        // .sqlx offline cache key byte-for-byte.
        let artifact = sqlx::query!(
            r#"
        SELECT id, path, size_bytes, checksum_sha256,
               checksum_md5, checksum_sha1,
               content_type, storage_key
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND path = $2
        LIMIT 1
        "#,
            repo.id,
            path,
        )
        .fetch_optional(&state.db)
        .await
        .map_err(map_db_err)?;

        // If artifact not found by exact path, try SNAPSHOT resolution
        match artifact {
            Some(a) => Some(a),
            None if path.contains("-SNAPSHOT") => {
                if let Some(resolved) = resolve_snapshot_artifact(&state.db, repo.id, path).await {
                    // #4286: the exact-path arm below gates its row with
                    // `check_artifact_download`; the alias-resolved row must
                    // pass the same quarantine + scan-policy gate before its
                    // bytes (or a presigned redirect to them) are served.
                    crate::services::quarantine_service::check_artifact_download(
                        &state.db,
                        resolved.id,
                    )
                    .await
                    .map_err(|e| e.into_response())?;
                    if let Some(not_modified) =
                        hosted_artifact_not_modified(request_headers, &resolved.checksum_sha256)
                    {
                        return Ok(not_modified);
                    }
                    let storage = state
                        .storage_for_repo(&repo.storage_location())
                        .map_err(|e| e.into_response())?;

                    // #1945: redirect eligible SNAPSHOT blob binaries to a
                    // presigned URL (records the download before the 302);
                    // non-blob SNAPSHOT files and filesystem backends stream.
                    if let Some(redirect) = proxy_helpers::try_hosted_blob_redirect(
                        state,
                        storage.as_ref(),
                        path,
                        &resolved.storage_key,
                        resolved.id,
                        resolved.size_bytes,
                        ctx,
                    )
                    .await
                    {
                        return Ok(redirect);
                    }

                    let content = storage
                        .get(&resolved.storage_key)
                        .await
                        .map_err(map_storage_err)?;
                    // #4989: verified against the resolved row (#4323).
                    crate::storage::verify::verify_stored_bytes(
                        &content,
                        &resolved.checksum_sha256,
                        &resolved.path,
                        resolved.size_bytes,
                        || format!("{repo_key}/{}", resolved.path),
                    )?;

                    let headers = hosted_artifact_headers(
                        path,
                        content.len() as i64,
                        &resolved.checksum_sha256,
                        None,
                        None,
                    );
                    return Ok((StatusCode::OK, headers, Body::from(content)).into_response());
                }
                None
            }
            None => None,
        }
    } else {
        None
    };

    // If artifact not found locally, try proxy for remote repos
    let artifact = match artifact {
        Some(a) => a,
        None => {
            if repo.repo_type == RepositoryType::Remote {
                // #4702: the age gate decides before any byte is fetched,
                // scanned or served.
                maven_remote_age_gate(state, repo, repo_key, path).await?;
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&repo.upstream_url, &state.proxy_service)
                {
                    // #4100: scan-on-proxy gates the PACKAGE archives a Maven,
                    // Gradle or sbt client resolves through this route (jar /
                    // war / ear; see `maven_scan_target`). The gate fetches
                    // buffered, cache-first, and records the serve itself.
                    // POMs, Gradle module files, signatures, checksums and
                    // metadata never reach it, and a repository that has not
                    // enabled scan-on-proxy keeps the streaming path below
                    // untouched.
                    if let Some(target) = maven_scan_target(path) {
                        if let Some(policy) =
                            proxy_helpers::remote_scan_policy(&state.db, repo.id).await?
                        {
                            let remote = MavenRemote {
                                proxy,
                                repo_id: repo.id,
                                repo_key,
                                upstream_url,
                            };
                            return serve_scanned_maven_archive(
                                state,
                                &remote,
                                &target.path,
                                target.coordinate.as_ref(),
                                policy,
                                ctx,
                            )
                            .await;
                        }
                    }
                    let response = maven_remote_stream(
                        proxy,
                        repo.id,
                        repo_key,
                        upstream_url,
                        path,
                        ctx.is_head,
                    )
                    .await?;
                    // #3265: count the proxy serve. Every other proxying
                    // format (pypi, npm, and the shared
                    // `try_remote_or_virtual_download` path) records here;
                    // Maven has its own remote branch and was the one
                    // format that never did, so a jar pulled through a
                    // maven-central proxy always reported 0 downloads.
                    // HEAD-guarded + best-effort inside. #3778: recorded off
                    // the response path (spawned task).
                    proxy_helpers::record_proxy_download_deferred(
                        state, repo.id, repo_key, path, ctx,
                    )
                    .await;
                    return Ok(response);
                }
            }
            // Virtual repo: try each member in priority order
            if repo.repo_type == RepositoryType::Virtual {
                let db = state.db.clone();
                let artifact_path = path.to_string();

                // Supply-chain shadowing guard (#1217 follow-up, ak-hv3s).
                // Originally this used the generic `name`-only guard
                // (`virtual_non_remote_owns_name`) keyed off
                // `coords.artifact_id`. That over-matched across
                // groupIds: a local `com.example.mylib:common:1.0` shadowed
                // every remote `com/.../common/...` lookup, returning
                // 404 instead of falling through to the remote member
                // (#1287). The Maven-aware variant matched the full
                // groupId+artifactId path prefix so only true GA
                // collisions activated the suppression — but GA
                // granularity was still too coarse: a local member
                // owning ANY version of a coordinate suppressed remote
                // resolution for EVERY version, so a request for a
                // remote-only version 404'd instead of falling through
                // to the remote member (#2328). The guard now matches
                // the full groupId+artifactId+version directory, which
                // is exactly the scope of the dependency-confusion
                // attack it defends against: only a locally published
                // G:A:V can be substituted by a remote response, so
                // only that G:A:V needs remote resolution suppressed.
                // If the path fails to parse as a Maven coordinate
                // (eg. dynamic metadata.xml requests reach this branch
                // from earlier fall-through), skip the guard rather
                // than block the request.
                // The shadowing guard and the serve walk need the SAME member
                // set, one narrowed and one not, so it is read once here rather
                // than once per consumer.
                let all_members = proxy_helpers::fetch_virtual_members(&state.db, repo.id).await?;

                // #1804: authorize each member against the caller before any of
                // its bytes can be served. A public virtual repo must not turn
                // into a confused deputy that streams its PRIVATE members'
                // artifacts to anonymous / unprivileged callers. Members the
                // caller could not read directly are dropped, so a denied
                // member behaves exactly as if it did not contain the artifact
                // (404), never leaking its existence.
                //
                // The fallible form, as sbt uses: a failed visibility query is
                // a retryable server error, not a definitive 404 (#3321).
                let members = proxy_helpers::try_authorize_virtual_members_or_challenge(
                    &state.db,
                    auth,
                    repo.id,
                    all_members.clone(),
                )
                .await?;

                // UNFILTERED-ENFORCEMENT: the dependency-confusion guard must
                // see every member, narrowed or not. A caller who cannot read
                // the member that owns this G:A:V would otherwise escape the
                // guard and be served the remote's answer for it.
                let local_owns = match MavenHandler::parse_coordinates(path) {
                    Ok(coords) => {
                        proxy_helpers::virtual_non_remote_owns_maven_gav_in(
                            &state.db,
                            repo.id,
                            &all_members,
                            &coords.group_id,
                            &coords.artifact_id,
                            &coords.version,
                        )
                        .await?
                    }
                    Err(_) => false,
                };
                let proxy_for_virtual = if local_owns {
                    None
                } else {
                    state.proxy_service.as_deref()
                };

                // GHSA-hm87-38mh-69vr: the gate in `download` read the
                // Virtual's own curation only; each Remote member's rules
                // decide whether it serves. With every Remote member disabled
                // there is nothing to decide.
                let members = if proxy_for_virtual.is_some() {
                    maven_curation_members(state, members, path).await?
                } else {
                    members
                };

                // #4702: Remote members whose age gate withholds this version
                // never serve it; when no other member has it, the client gets
                // that gate's 451. A locally owned GAV disables every Remote
                // member already, so there is nothing to gate.
                let (members, age_refusal) = if proxy_for_virtual.is_some() {
                    maven_virtual_age_gate_members(state, members, path).await?
                } else {
                    (members, None)
                };

                let local_fetch = |member_id: Uuid, location: crate::storage::StorageLocation| {
                    let db = db.clone();
                    let state = state.clone();
                    let artifact_path = artifact_path.clone();
                    async move {
                        // Fast path: strict path match (covers release artifacts
                        // and SNAPSHOT files deployed under their `-SNAPSHOT` alias).
                        //
                        // #4286: only a genuine miss (404) falls through to the
                        // fallbacks below. A quarantine / scan-policy refusal
                        // (403/409) or an infrastructure error from the gated
                        // lookup is this member's answer; swallowing it let the
                        // storage-direct fallback anchor on a different,
                        // passing GAV sibling and serve the refused bytes.
                        match proxy_helpers::local_fetch_by_path(
                            &db,
                            &state,
                            member_id,
                            &location,
                            &artifact_path,
                        )
                        .await
                        {
                            Ok(result) => return Ok(result),
                            Err(resp) if resp.status() == StatusCode::NOT_FOUND => {}
                            Err(resp) => return Err(resp),
                        }

                        // Fallback A: SNAPSHOT alias resolution (#839).
                        // Maven deploys store SNAPSHOTs under timestamped filenames
                        // (`foo-1.0-20260101.120000-1.jar`). The client still asks
                        // for the `-SNAPSHOT` filename, so map that alias to the
                        // latest timestamped file before giving up.
                        //
                        // For SNAPSHOT paths we ALWAYS stop here — never fall
                        // through to the storage-direct fallback below. The
                        // storage path is keyed by the literal `-SNAPSHOT`
                        // string the client sent, but SNAPSHOT bytes on disk
                        // live under the timestamped filename — so the storage
                        // probe would either 404 cleanly (best case) or, if
                        // member A happens to carry a stale snapshot of a
                        // different artifact at the same -SNAPSHOT path, serve
                        // that stale byte stream instead of advancing the
                        // virtual-resolution loop to member B. Confine the
                        // SNAPSHOT codepath to its dedicated helper.
                        let is_snapshot = artifact_path.contains("-SNAPSHOT");
                        if is_snapshot {
                            return maven_local_fetch_snapshot(
                                &db,
                                &state,
                                member_id,
                                &location,
                                &artifact_path,
                            )
                            .await;
                        }
                        if let Ok(result) = maven_local_fetch_snapshot(
                            &db,
                            &state,
                            member_id,
                            &location,
                            &artifact_path,
                        )
                        .await
                        {
                            return Ok(result);
                        }

                        // Legacy storage-direct fallback for old Maven rows
                        // created by the former GAV grouping model. Fresh
                        // uploads now create one artifact row per physical
                        // Maven asset, but older repositories may still only
                        // have a primary row while companion bytes live at
                        // `maven/<path>`. The helper gates this on a known
                        // Maven companion path and an active, non-quarantined
                        // primary artifact in the same GAV directory.
                        crate::api::handlers::maven_proxy::maven_local_fetch_storage_fallback(
                            &db,
                            &state,
                            member_id,
                            &location,
                            &artifact_path,
                        )
                        .await
                    }
                };

                // A Remote member's fill is gated on its own `.sha1`, as a
                // direct pull from that member is.
                let member_digest = maven_member_commit_digest(state.proxy_service.as_ref(), path);
                let member_digest = &member_digest;

                // #4100: a scanning Remote member serves its package archive
                // through the scan gate (stricter-of-two policy, see
                // `walk_virtual_members_with_scan`); runs of non-scanning
                // members keep the resolver below. A locally owned GAV
                // (`local_owns`) disables every Remote member anyway, so it
                // never reaches the gate.
                if let (Some(target), Some(proxy)) = (
                    maven_scan_target(path),
                    proxy_for_virtual.and(state.proxy_service.as_ref()),
                ) {
                    // A hosted member's serve on the walk is counted exactly
                    // as on the fallback resolver below (#4268), and a member
                    // policy block ends the walk where any other failure moves
                    // on to the next member.
                    let local_fetch = &local_fetch;
                    let resolve_run = |run: Vec<crate::models::repository::Repository>,
                                       fallback| async move {
                        let members = run.clone();
                        match proxy_helpers::resolve_virtual_download_from_members_with_origin(
                            run,
                            fallback,
                            proxy_for_virtual,
                            path,
                            Some(ctx),
                            local_fetch,
                            Some(member_digest),
                        )
                        .await
                        {
                            Ok(served) => Some(
                                maven_virtual_response(
                                    state,
                                    proxy_for_virtual,
                                    &members,
                                    served,
                                    path,
                                    ctx,
                                )
                                .await,
                            ),
                            Err(resp) => proxy_helpers::unscanned_run_failure(resp),
                        }
                    };
                    let target = &target;
                    let scanned = |member: crate::models::repository::Repository, policy| async move {
                        let upstream_url = member.upstream_url.clone().unwrap_or_default();
                        let remote = MavenRemote {
                            proxy,
                            repo_id: member.id,
                            repo_key: &member.key,
                            upstream_url: &upstream_url,
                        };
                        serve_scanned_maven_archive(
                            state,
                            &remote,
                            &target.path,
                            target.coordinate.as_ref(),
                            policy,
                            ctx,
                        )
                        .await
                    };
                    if let Some(served) = proxy_helpers::walk_virtual_members_with_scan(
                        &state.db,
                        repo.id,
                        members.clone(),
                        resolve_run,
                        scanned,
                    )
                    .await
                    {
                        return maven_virtual_age_gate_answer(served, age_refusal);
                    }
                }

                // #5810: the virtual's member-fallback policy (the scan walk
                // above reads its own only when it walks).
                let fallback = proxy_helpers::virtual_member_fallback(&state.db, repo.id).await;
                let resolved_from = members.clone();
                let served = match proxy_helpers::resolve_virtual_download_from_members_with_origin(
                    members,
                    fallback,
                    proxy_for_virtual,
                    path,
                    Some(ctx),
                    local_fetch,
                    Some(member_digest),
                )
                .await
                {
                    Ok(served) => served,
                    Err(resp) => {
                        return maven_virtual_age_gate_answer(Err(resp), age_refusal);
                    }
                };

                // Only the winning member's result reaches here, so a hosted
                // winner counts once; proxy-member and row-less legacy serves
                // are not counted here (#1278).
                return maven_virtual_response(
                    state,
                    proxy_for_virtual,
                    &resolved_from,
                    served,
                    path,
                    ctx,
                )
                .await;
            }

            // Legacy hosted fallback for repositories populated before Maven
            // uploads started indexing every physical asset as an artifact row.
            // Direct byte access remains available for those older companion
            // files while new uploads resolve through the exact `artifacts.path`.
            //
            // This fallback reads a bare `maven/{path}` key with no artifact row
            // scoped to the caller's repository. On backends that physically
            // isolate each repository's key space (filesystem, rooted at the
            // repo's storage_path) that is always sound. On shared cloud
            // namespaces (S3/GCS/Azure) the same flat key can belong to a
            // *different* repository, so the fallback runs only when the catalog
            // attributes the key to this repository (#2504, #2574 — the same
            // ownership rule as the write guard). A foreign-owned or
            // unattributed key 404s rather than serving another repo's bytes.
            // Repo-scoped candidate first (#2624): row-less sidecars written
            // under the scoped scheme (checksums, verbatim metadata) live at
            // `maven/{repo.id}/{path}`. The key embeds this repository's id,
            // so it needs no attribution gate.
            //
            // #4837: scoped keys exist only for uploads this server performed
            // under the scoped scheme, and every non-row-less one of those also
            // inserts its `artifacts` row in the same request. A REAL artifact
            // coordinate reaching this point with no live row therefore has no
            // publish behind it — it is the object of an upload whose ledger
            // transaction failed. The scoped prefix must not turn that
            // rejected deploy into a 200. Only
            // the two path classes the scoped read exists for are served here;
            // published artifacts resolve through their row above.
            let rowless = is_rowless_maven_path(path);
            if rowless
                && (repo.repo_type == RepositoryType::Local
                    || repo.repo_type == RepositoryType::Staging)
            {
                if let Some(scoped_key) = crate::storage::StorageKeyScheme::from_env()
                    .scoped_read_key(&repo.storage_backend, "maven", repo.id, path)
                {
                    let storage = state
                        .storage_for_repo(&repo.storage_location())
                        .map_err(|e| e.into_response())?;
                    if let Ok(stream) = storage.get_stream(&scoped_key).await {
                        super::maven_proxy::enforce_rowless_file_gate(&state.db, repo.id, path)
                            .await?;
                        let ct = content_type_for_path(path);
                        return Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, ct)
                            .body(Body::from_stream(stream))
                            .unwrap());
                    }
                }
            }
            let legacy_storage_key = format!("maven/{}", path);
            if (repo.repo_type == RepositoryType::Local
                || repo.repo_type == RepositoryType::Staging)
                // #5773: a soft-deleted row tombstones the path. The object is
                // still in storage for the trash/restore window, but the
                // deletion must hold on every read route, so the legacy
                // fallback serves only objects the catalog has never seen.
                && !soft_deleted_row_exists(&state.db, repo.id, path).await
                && crate::services::maven_flat_attribution::flat_key_readable(
                    &state.db,
                    repo.id,
                    &repo.storage_backend,
                    &legacy_storage_key,
                )
                .await
            {
                let storage = state
                    .storage_for_repo(&repo.storage_location())
                    .map_err(|e| e.into_response())?;
                if let Ok(stream) = storage.get_stream(&legacy_storage_key).await {
                    // The file has no row, so the hold and the scan policy of
                    // its version's main file decide.
                    super::maven_proxy::enforce_rowless_file_gate(&state.db, repo.id, path).await?;
                    let ct = content_type_for_path(path);
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, ct)
                        .body(Body::from_stream(stream))
                        .unwrap());
                }
            }

            return Err(AppError::NotFound("File not found".to_string()).into_response());
        }
    };

    // Check quarantine status before serving
    crate::services::quarantine_service::check_artifact_download(&state.db, artifact.id)
        .await
        .map_err(|e| e.into_response())?;

    if let Some(not_modified) =
        hosted_artifact_not_modified(request_headers, &artifact.checksum_sha256)
    {
        return Ok(not_modified);
    }

    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;

    // #1945: offload large hosted blob binaries (.jar/.war/.aar/.zip/.tar.gz/
    // .jmod) to a presigned S3 redirect instead of streaming them through the
    // backend process. POM/module/metadata (non-blob extensions) and filesystem
    // backends fall through to the inline stream below. The helper records the
    // download before issuing the 302 (count-at-redirect, #2260).
    if let Some(redirect) = proxy_helpers::try_hosted_blob_redirect(
        state,
        storage.as_ref(),
        path,
        &artifact.storage_key,
        artifact.id,
        artifact.size_bytes,
        ctx,
    )
    .await
    {
        return Ok(redirect);
    }

    let stream = storage
        .get_stream(&artifact.storage_key)
        .await
        .map_err(map_storage_err)?;
    // #4989: verify the stored bytes against the row (#4323).
    let stream = crate::storage::verify::verify_row_serve(
        stream,
        &artifact.checksum_sha256,
        &artifact.path,
        artifact.size_bytes,
        ctx.is_head,
        || format!("{repo_key}/{}", artifact.path),
    )
    .await?;

    // Record download
    crate::services::artifact_service::record_download(&state.db, artifact.id, ctx).await;

    let headers = hosted_artifact_headers(
        path,
        artifact.size_bytes,
        &artifact.checksum_sha256,
        artifact.checksum_md5.as_deref(),
        artifact.checksum_sha1.as_deref(),
    );
    Ok((StatusCode::OK, headers, Body::from_stream(stream)).into_response())
}

/// `Cache-Control` of a hosted artifact. A SNAPSHOT alias can point at new
/// bytes at any time, so a client may keep a copy but revalidates it, which
/// the ETag makes a 304
const HOSTED_ARTIFACT_CACHE_CONTROL: &str = "no-cache";

/// The strong ETag of a hosted artifact, its quoted SHA-256 (#5871)
fn hosted_artifact_etag(checksum_sha256: &str) -> String {
    format!("\"{checksum_sha256}\"")
}

/// The 304 for a hosted artifact the client already holds (#5871). Only
/// called once the download gate passed, so a blocked artifact stays 403
fn hosted_artifact_not_modified(
    request_headers: &HeaderMap,
    checksum_sha256: &str,
) -> Option<Response> {
    cache_headers::check_conditional_request_with(
        request_headers,
        &hosted_artifact_etag(checksum_sha256),
        HOSTED_ARTIFACT_CACHE_CONTROL,
        None,
    )
}

/// Response headers of a hosted artifact: type, length, ETag and checksums
fn hosted_artifact_headers(
    path: &str,
    size_bytes: i64,
    checksum_sha256: &str,
    checksum_md5: Option<&str>,
    checksum_sha1: Option<&str>,
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(content_type_for_path(path)),
    );
    headers.insert(CONTENT_LENGTH, HeaderValue::from(size_bytes));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static(HOSTED_ARTIFACT_CACHE_CONTROL),
    );
    let checksums = [
        (ETAG, Some(hosted_artifact_etag(checksum_sha256))),
        (
            HeaderName::from_static("x-checksum-sha256"),
            Some(checksum_sha256.to_string()),
        ),
        (
            HeaderName::from_static("x-checksum-md5"),
            checksum_md5.map(str::to_string),
        ),
        (
            HeaderName::from_static("x-checksum-sha1"),
            checksum_sha1.map(str::to_string),
        ),
    ];
    for (name, value) in checksums {
        if let Some(value) = value.and_then(|v| HeaderValue::from_str(&v).ok()) {
            headers.insert(name, value);
        }
    }
    headers
}

/// Whether a Maven checksum (`*.md5` / `*.sha1`) for an artifact should be
/// computed from a locally-stored artifact via [`serve_computed_checksum`]
/// (i.e. a DB lookup in the `artifacts` table).
///
/// Only hosted repositories (`Local` / `Staging`) store artifacts in the
/// `artifacts` table. `Remote` repos cache artifacts in the proxy cache, so the
/// DB lookup always fails and the request must be proxied upstream instead
/// (#1599). `Virtual` repos are resolved per-member, so this returns `false`
/// for the virtual itself.
///
/// Takes the raw `repo_type` string (as stored on `RepoInfo`) so it can be
/// unit-tested without constructing a full repository row.
fn checksum_compute_eligible(repo_type: &str) -> bool {
    repo_type == RepositoryType::Local || repo_type == RepositoryType::Staging
}

/// The hosted artifact row a checksum request describes (#4288 item 2): the
/// exact path, or for a `-SNAPSHOT` alias the latest timestamped row, the
/// same resolution the artifact read uses.
struct ChecksumTarget {
    id: uuid::Uuid,
    /// The resolved artifact path: `base_path` itself, or the timestamped
    /// name a `-SNAPSHOT` alias resolved to.
    path: String,
    storage_key: String,
    checksum_sha256: String,
}

/// Resolve [`ChecksumTarget`] for `base_path` in a hosted repository.
/// `Ok(None)` when no live row describes the path (nothing to gate, nothing
/// to compute). A failed query (exact path or `-SNAPSHOT` alias) is an error,
/// never `None`, so a database fault cannot let a stored sidecar answer
/// without its gate.
async fn resolve_checksum_target(
    db: &PgPool,
    repo_id: uuid::Uuid,
    base_path: &str,
) -> Result<Option<ChecksumTarget>, Response> {
    let artifact = sqlx::query!(
        r#"
        SELECT id, storage_key, checksum_sha256
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND path = $2
        LIMIT 1
        "#,
        repo_id,
        base_path,
    )
    .fetch_optional(db)
    .await
    .map_err(map_db_err)?;

    if let Some(a) = artifact {
        return Ok(Some(ChecksumTarget {
            id: a.id,
            path: base_path.to_string(),
            storage_key: a.storage_key,
            checksum_sha256: a.checksum_sha256,
        }));
    }
    if !base_path.contains("-SNAPSHOT") {
        return Ok(None);
    }
    Ok(fetch_snapshot_artifact(db, repo_id, base_path)
        .await
        .map_err(map_db_err)?
        .map(|r| ChecksumTarget {
            id: r.id,
            path: r.path,
            storage_key: r.storage_key,
            checksum_sha256: r.checksum_sha256,
        }))
}

/// Apply the described artifact's download gate (quarantine, then scan
/// policy) to its checksum (#4288 item 2). A refusal answers 404, as if no
/// checksum existed: the hash of a held artifact is not served, and the 404
/// says nothing the artifact route does not. A gate that cannot decide
/// (database error) is that error, never a served checksum.
async fn gate_checksum_target(db: &PgPool, target: &ChecksumTarget) -> Result<(), Response> {
    match crate::services::quarantine_service::check_artifact_download(db, target.id).await {
        Ok(()) => Ok(()),
        Err(AppError::Conflict(_)) | Err(AppError::Authorization(_)) => {
            Err(AppError::NotFound("File not found".to_string()).into_response())
        }
        Err(e) => Err(e.into_response()),
    }
}

/// Serve the checksum of an already resolved and gated [`ChecksumTarget`].
async fn serve_computed_checksum(
    state: &SharedState,
    location: &crate::storage::StorageLocation,
    target: &ChecksumTarget,
    checksum_type: ChecksumType,
) -> Result<Response, Response> {
    // For SHA-256 we already have it stored
    let checksum = match checksum_type {
        ChecksumType::Sha256 => target.checksum_sha256.clone(),
        _ => {
            let storage = state.storage_for_repo_or_500(location)?;
            let content = storage
                .get(&target.storage_key)
                .await
                .map_err(map_storage_err)?;
            compute_checksum(&content, checksum_type)
        }
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from(checksum))
        .unwrap())
}

fn compute_checksum(data: &[u8], checksum_type: ChecksumType) -> String {
    match checksum_type {
        ChecksumType::Md5 => {
            use md5::Md5;
            let mut hasher = Md5::new();
            md5::Digest::update(&mut hasher, data);
            format!("{:x}", md5::Digest::finalize(hasher))
        }
        ChecksumType::Sha1 => {
            use sha1::Sha1;
            let mut hasher = Sha1::new();
            sha1::Digest::update(&mut hasher, data);
            format!("{:x}", sha1::Digest::finalize(hasher))
        }
        ChecksumType::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(data);
            format!("{:x}", hasher.finalize())
        }
        ChecksumType::Sha512 => {
            use sha2::Sha512;
            let mut hasher = Sha512::new();
            hasher.update(data);
            format!("{:x}", hasher.finalize())
        }
    }
}

/// The version directory of a Maven file path, with its trailing `/`
/// (`com/acme/demo/1.0/demo-1.0.jar` -> `com/acme/demo/1.0/`): the directory
/// whose files together make up the version (#4633).
pub(crate) fn maven_version_directory(path: &str) -> Option<&str> {
    path.rfind('/').map(|i| &path[..=i])
}

pub(crate) fn maven_package_name(coords: &MavenCoordinates) -> String {
    format!("{}:{}", coords.group_id, coords.artifact_id)
}

pub(crate) fn maven_package_description(metadata: &serde_json::Value) -> Option<String> {
    metadata
        .get("description")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
}

pub(crate) fn build_maven_package_catalog_metadata(
    coords: &MavenCoordinates,
    metadata: &serde_json::Value,
) -> serde_json::Value {
    let mut catalog = serde_json::json!({
        "format": "maven",
        "groupId": coords.group_id,
        "artifactId": coords.artifact_id,
    });

    for key in ["name", "description", "url", "dependencies"] {
        if let Some(value) = metadata.get(key) {
            catalog[key] = value.clone();
        }
    }

    catalog
}

fn should_enqueue_maven_sync_tasks(headers: &HeaderMap) -> bool {
    !super::is_replication_request(headers)
}

// Lock-name namespace of [`lock_maven_publish_key`], shared with promotion.
use super::publish_lock::MAVEN_PUBLISH_LOCK_NAMESPACE;

/// Take the transaction-scoped lock that serialises every decision about the
/// object at one hosted Maven storage key (#4837).
///
/// Two holders exist: the publishing transaction of `upload` (which holds it
/// across the storage write, so a competing first upload cannot overwrite the
/// winner's object, #4892) and the cleanup in
/// [`super::publish_lock::discard_unreferenced_publish_object`].
/// The lock name is the physical object:
/// backend plus key, plus the repository id on repo-isolated backends
/// (filesystem), where the same key string in two repositories names two
/// different objects. A hash collision between two names only serialises two
/// unrelated publishes; it never lets two holders of one name overlap.
async fn lock_maven_publish_key(
    conn: &mut sqlx::PgConnection,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<(), sqlx::Error> {
    super::publish_lock::lock_publish_key(
        conn,
        MAVEN_PUBLISH_LOCK_NAMESPACE,
        repository_id,
        storage_backend,
        storage_key,
    )
    .await
}

/// Limit only the wait for this key (#7445). A local setting is scoped to
/// the transaction, so restore it before the quota and ledger operations.
/// Leave a shorter operator-supplied timeout alone.
async fn begin_maven_publish(
    db: &PgPool,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, Response> {
    let mut tx = db.begin().await.map_err(map_db_err)?;
    let previous: Option<String> = sqlx::query_scalar(
        "SELECT current_setting('lock_timeout') \
         WHERE current_setting('lock_timeout')::interval NOT BETWEEN \
               interval '1 millisecond' AND interval '10 seconds'",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(map_db_err)?;
    if previous.is_some() {
        sqlx::query("SET LOCAL lock_timeout = '10s'")
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
    }

    if let Err(err) =
        lock_maven_publish_key(&mut tx, repository_id, storage_backend, storage_key).await
    {
        // A failed lock statement aborts the transaction. Don't issue another
        // SET or try to acquire the same lock again for object cleanup.
        tx.rollback().await.map_err(map_db_err)?;
        if err.as_database_error().and_then(|e| e.code()).as_deref() == Some("55P03") {
            return Err(AppError::ServiceUnavailable(
                "Another Maven publish is still in progress for this key. Please retry.".into(),
            )
            .into_response());
        }
        return Err(map_db_err(err));
    }
    if let Some(previous) = previous {
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(previous)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
    }

    // Claim only after acquiring the lock. A timed-out waiter owns neither
    // a claim nor an object. The atomic first-writer gate (#2586) still runs
    // before storage and commits or rolls back with the artifact row.
    crate::services::maven_flat_attribution::claim_flat_key_for_write_on(
        &mut tx,
        repository_id,
        storage_backend,
        storage_key,
    )
    .await
    .map_err(|e| e.into_response())?;
    Ok(tx)
}

// ---------------------------------------------------------------------------
// PUT /maven/{repo_key}/*path — Upload artifact
// ---------------------------------------------------------------------------

async fn upload(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, path)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Response> {
    // GHSA-vvc3-h39c-mrq5: read-scoped API tokens were being accepted on
    // this push endpoint. Require the write scope before doing any work.
    let auth = require_auth_basic_scope(auth, "maven", "write:artifacts")?;
    let user_id = auth.user_id;
    let repo = resolve_maven_repo(&state.db, &repo_key, &state.repo_cache).await?;

    // Reject writes to remote/virtual repos
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;

    // Reject direct uploads to promotion-only repositories (non-admins). Such
    // repos accept artifacts only via the promotion path, not direct push.
    let promotion_only = sqlx::query_scalar!(
        "SELECT promotion_only FROM repositories WHERE id = $1",
        repo.id
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| proxy_helpers::internal_error("Database", e))?
    .unwrap_or(false);
    proxy_helpers::reject_direct_upload_if_promotion_only(promotion_only, auth.is_admin)?;

    // Storage drops empty and `.` segments, so another spelling of a
    // published path would pass the duplicate and checksum checks below, which
    // compare the path as sent, and overwrite the published object.
    crate::services::upload_service::validate_artifact_path(&path)
        .map_err(|e| AppError::Validation(e.to_string()).into_response())?;

    // #2624: on shared cloud namespaces new objects are written under a
    // repository-scoped key (`maven/{repository_id}/{path}`) so the physical
    // key can never collide with — or be claimed by — another repository.
    // Filesystem backends and the `STORAGE_KEY_SCHEME=flat` opt-out keep the
    // legacy `maven/{path}` shape. Existing objects are untouched: their
    // artifact rows still carry the flat key they were written under, and the
    // derived-read sites fall back to the flat key.
    let storage_key = crate::storage::StorageKeyScheme::from_env().write_key(
        &repo.storage_backend,
        "maven",
        repo.id,
        &path,
    );
    // Guard every flat-key write before it reaches storage (#2584). On a shared
    // cloud namespace this refuses to overwrite a *different* repository's object
    // living at this exact key (403). A repo-scoped key embeds this repository's
    // id and can never be foreign-owned, so the guard passes trivially there.
    // It is a READ-ONLY check: it must not
    // attribute the key here, because this runs before the bytes are written and
    // before coordinate parsing/validation that can still reject the request --
    // claiming here would flip ownership of a foreign *unattributed* key on any
    // aborted write and leak the victim's bytes (V3b). The attribution claim is
    // committed only after a successful `storage.put`, per branch below.
    crate::services::maven_flat_attribution::guard_flat_key_writable(
        &state.db,
        repo.id,
        &repo.storage_backend,
        &storage_key,
    )
    .await
    .map_err(|e| e.into_response())?;
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;

    // Stage the request body, computing SHA-256/SHA-1/MD5 in one pass and
    // never buffering the artifact in memory (#2517): on the repository's own
    // backend when it streams natively (S3, GCS, Azure; #3916), so a large jar
    // needs no local disk, else in a bounded scratch file. All three branches
    // below (checksum sidecar, maven-metadata.xml, and the artifact itself)
    // store from the staged body. The stager enforces `max_upload_size_bytes`
    // mid-stream (413 on breach).
    let (staged, digests) = super::repositories::GenericStagedBody::stage(
        &state,
        &repo.storage_location(),
        super::repositories::stages_on_backend(&repo.storage_backend, storage.as_ref()),
        body.into_data_stream(),
    )
    .await?;

    // If this is a checksum file (.sha1, .md5, .sha256), just store it and return.
    // These row-less puts create no artifact row, so attribution is committed
    // here -- only after the object bytes are durably written (#2574, V3b).
    if let Some((base_path, checksum_type)) = parse_checksum_path(&path) {
        // #5665: a sidecar of a stored artifact is held to that artifact's
        // rules: immutable once its release coordinate is published, and
        // never allowed to name a digest the stored bytes do not have.
        match check_checksum_sidecar_upload(
            &state.db,
            storage.as_ref(),
            &staged,
            repo.id,
            &storage_key,
            base_path,
            checksum_type,
        )
        .await
        {
            Ok(SidecarUpload::Store) => {}
            // #5678: a retried PUT of the value already stored is a success,
            // not a conflict, and leaves the stored bytes untouched.
            Ok(SidecarUpload::AlreadyStored) => {
                staged.discard().await;
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from("OK"))
                    .unwrap());
            }
            Err(refusal) => {
                staged.discard().await;
                return Err(refusal);
            }
        }
        // Atomically claim the flat key BEFORE writing its bytes: exactly one
        // concurrent first-publisher wins, the rest are refused, so the stored
        // bytes and the attributed owner can never disagree (#2586). Release the
        // freshly-inserted claim if the put itself fails (V3b). The staged
        // stream is opened first so a local scratch-file failure never claims.
        let write = staged.prepare_write().await?;
        let claim = crate::services::maven_flat_attribution::claim_flat_key_for_write(
            &state.db,
            repo.id,
            &repo.storage_backend,
            &storage_key,
        )
        .await
        .map_err(|e| e.into_response())?;
        if let Err(e) = write.write(storage.as_ref(), &storage_key).await {
            release_flat_key_claim_best_effort(
                &state.db,
                claim,
                repo.id,
                &repo.storage_backend,
                &storage_key,
            )
            .await;
            return Err(map_storage_err(e));
        }
        return Ok(Response::builder()
            .status(StatusCode::CREATED)
            .body(Body::from("Created"))
            .unwrap());
    }

    // If this is a maven-metadata.xml upload, just store it. Row-less put: same
    // claim-on-write-success rule as the checksum branch (#2574, V3b).
    //
    // #4889 decision: an artifact-level version index deliberately stays
    // row-less and is not pushed to peers. It is a mutable aggregate of the
    // versions the peer receives, not a publishable coordinate; giving it an
    // artifact row would make a generated index look like a release and let
    // one deploy's snapshot overwrite the peer's own generated view. Peer
    // metadata is regenerated from the replicated versioned artifacts and
    // converges on its own.
    //
    // #4916: a group-level plugin-prefix document (`<plugins>`) cannot be
    // regenerated that way (it is the only copy of the prefix mapping), so it
    // takes the normal row-and-push path below.
    if MavenHandler::is_metadata(&path) {
        if let Some(document) =
            staged_plugin_prefix_document(&path, &staged, storage.as_ref()).await?
        {
            let published = publish_plugin_prefix_metadata(
                &state,
                &repo,
                &path,
                document,
                &storage_key,
                &storage,
                user_id,
                &headers,
            )
            .await;
            staged.discard().await;
            return published;
        }
        // Row-less metadata put: atomic claim-gate before the write, same as the
        // checksum branch (#2586); release on put failure (V3b). Staged stream
        // opened first so a local scratch-file failure never claims.
        let write = staged.prepare_write().await?;
        let claim = crate::services::maven_flat_attribution::claim_flat_key_for_write(
            &state.db,
            repo.id,
            &repo.storage_backend,
            &storage_key,
        )
        .await
        .map_err(|e| e.into_response())?;
        if let Err(e) = write.write(storage.as_ref(), &storage_key).await {
            release_flat_key_claim_best_effort(
                &state.db,
                claim,
                repo.id,
                &repo.storage_backend,
                &storage_key,
            )
            .await;
            return Err(map_storage_err(e));
        }
        return Ok(Response::builder()
            .status(StatusCode::CREATED)
            .body(Body::from("Created"))
            .unwrap());
    }

    // Parse Maven coordinates from the path
    let coords = MavenHandler::parse_coordinates(&path)
        .map_err(|e| AppError::Validation(format!("Invalid Maven path: {}", e)).into_response())?;

    // Content digests for the canonical artifact row come from the single
    // streaming stage pass. Maven checksum sidecars are stored separately, but
    // the artifact ledger still carries the common digests so checksum search,
    // replication, and API responses have the same fidelity as generic uploads.
    let checksum_sha256 = digests.sha256.clone();
    let checksum_sha1 = digests.sha1.clone();
    let checksum_md5 = digests.md5.clone();

    let size_bytes = staged.size_bytes();
    let ct = content_type_for_path(&path);

    // Check for active (non-deleted) duplicate
    let existing = sqlx::query_scalar!(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        repo.id,
        path,
    )
    .fetch_optional(&state.db)
    .await
    .map_err(map_db_err)?;

    // #3839: one definition of Maven mutability, owned by the classifier
    // module and sharing its path-component-aware `-SNAPSHOT` test (#3554), so
    // `1.0-SNAPSHOT-rc1` is a release here exactly as it is to the proxy
    // cache. Every file under a `-SNAPSHOT` directory, a timestamped unique
    // snapshot included, is republishable: a build may deploy the same
    // attached artifact twice, and snapshots are documented as overwritable
    // (#4476).
    let republishable = crate::services::cache_classifier::maven_coordinate_is_republishable(&path);

    // A republishable coordinate (a SNAPSHOT file, maven-metadata) is
    // rewritten in place by the `ON CONFLICT` upsert below (#3587) — no
    // preflight DELETE, which was itself the race: two concurrent PUTs of
    // the same path both saw no row, both INSERTed, and the loser surfaced
    // the `artifacts_repository_id_path_key` violation as a 500.
    if existing.is_some() && !republishable {
        return Err(AppError::Conflict("Artifact already exists".to_string()).into_response());
    }

    // Refuse an over-quota upload before claiming the key or writing its
    // bytes (#4422), and before the trash row below is removed.
    super::publish_quota::preflight_publish_quota(
        &state.db,
        repo.id,
        super::publish_quota::PublishAt::Path(&path),
        size_bytes,
    )
    .await?;

    if existing.is_none() {
        // Clean up any soft-deleted artifact at the same path so the
        // UNIQUE(repository_id, path) constraint doesn't block re-upload —
        // unless this is a release-immutability swap (delete + re-upload of
        // DIFFERENT bytes to an immutable coordinate), which is rejected.
        super::cleanup_soft_deleted_artifact_checked(
            &state.db,
            &crate::models::repository::RepositoryFormat::Maven,
            repo.id,
            &path,
            &checksum_sha256,
        )
        .await
        .map_err(|e| e.into_response())?;
    }

    // Build metadata JSON for this physical Maven file. `parse_metadata` only
    // inspects the body for POM files (small XML); every other maven file (jars,
    // ...) derives its metadata from the coordinates alone. Read the small POM
    // back from the staged file before the publish transaction: a POM that
    // cannot be read is rejected without writing anything.
    let handler = MavenHandler::new();
    let pom_bytes = if MavenHandler::is_pom(&path) {
        match staged.read_all(storage.as_ref()).await {
            Ok(bytes) => bytes,
            Err(e) => {
                return Err(proxy_helpers::internal_error("Reading staged POM", e));
            }
        }
    } else {
        Bytes::new()
    };
    let mut file_metadata =
        crate::formats::FormatHandler::parse_metadata(&handler, &path, &pom_bytes)
            .await
            .unwrap_or_else(|_| {
                serde_json::json!({
                    "groupId": coords.group_id,
                    "artifactId": coords.artifact_id,
                    "version": coords.version,
                    "extension": coords.extension,
                })
            });

    let name = coords.artifact_id.clone();
    let package_name = maven_package_name(&coords);
    let (package_description, package_metadata) = if MavenHandler::is_pom(&path) {
        (
            maven_package_description(&file_metadata),
            Some(build_maven_package_catalog_metadata(
                &coords,
                &file_metadata,
            )),
        )
    } else {
        (None, None)
    };

    file_metadata["groupId"] = serde_json::Value::String(coords.group_id.clone());
    file_metadata["artifactId"] = serde_json::Value::String(coords.artifact_id.clone());
    file_metadata["version"] = serde_json::Value::String(coords.version.clone());
    file_metadata["extension"] = serde_json::Value::String(coords.extension.clone());
    if let Some(classifier) = &coords.classifier {
        file_metadata["classifier"] = serde_json::Value::String(classifier.clone());
    }

    let mut tx =
        match begin_maven_publish(&state.db, repo.id, &repo.storage_backend, &storage_key).await {
            Ok(tx) => tx,
            Err(response) => {
                staged.discard().await;
                return Err(response);
            }
        };

    // The artifact row and its `artifact_metadata` row commit together, as
    // `upload.rs` and `artifact_service.rs` already do for the shared upload
    // path (#3587 review): a metadata write that fails after the row landed
    // would otherwise leave a live artifact with no Maven metadata, and a
    // concurrent republish must never observe the row without it.
    //
    // #4837/#4892: the storage write runs INSIDE this transaction, after
    // `lock_maven_publish_key`. Two first uploads of one immutable coordinate
    // therefore serialise here, and the second one sees the first one's
    // committed row under the lock BEFORE its write, so it answers 409
    // without ever touching the winner's object. The winner writes under the
    // same lock, so no overlapping upload or failed-publish cleanup can
    // replace the bytes the row names. Every failure after the write rolls the
    // row and ownership claim back. Cleanup re-takes the same lock before
    // removing an unreferenced object.
    let published: Result<(uuid::Uuid, chrono::DateTime<chrono::Utc>), Response> = async {
        // Decide the race for an immutable coordinate under the lock, BEFORE
        // the write: every hosted publish of this key holds the lock across
        // its write and its commit, so a row committed by a competing first
        // upload is visible here, and the loser answers 409 without touching
        // the winner's object (#4892). The upsert below keeps its
        // `WHERE false` guard as the backstop for writers that do not take
        // this lock.
        if !republishable {
            let taken: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM artifacts \
                 WHERE repository_id = $1 AND path = $2 AND is_deleted = false)",
            )
            .bind(repo.id)
            .bind(&path)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;
            if taken {
                return Err(
                    AppError::Conflict("Artifact already exists".to_string()).into_response()
                );
            }
        }
        // Store the file while holding only this key's publish lock. The
        // repository-wide locks this transaction takes next (the quota
        // admission's ledger and project rows, and the usage-ledger rows the
        // commit-time apply updates since #5084) are acquired after the write,
        // so a slow object write never stalls other uploads into the same
        // repository or project. The bytes are streamed from the staged
        // scratch file, not a heap buffer (#2517), or copied server-side from
        // the staging object on the backend (#3916).
        staged
            .prepare_write()
            .await?
            .write(storage.as_ref(), &storage_key)
            .await
            .map_err(map_storage_err)?;

        super::publish_quota::admit_publish_in_tx(&mut tx, &state.db, repo.id, &path, size_bytes)
            .await?;
        let (artifact_id, artifact_created): (uuid::Uuid, chrono::DateTime<chrono::Utc>) =
            sqlx::query_as(concat!(
                r#"
                INSERT INTO artifacts (
                    repository_id, path, name, version, size_bytes,
                    checksum_sha256, checksum_sha1, checksum_md5,
                    content_type, storage_key, uploaded_by
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                ON CONFLICT (repository_id, path) DO UPDATE SET "#,
                crate::services::quarantine_service::upsert_hold_reset_sql!(),
                r#"
                    name = EXCLUDED.name,
                    version = EXCLUDED.version,
                    size_bytes = EXCLUDED.size_bytes,
                    checksum_sha256 = EXCLUDED.checksum_sha256,
                    checksum_sha1 = EXCLUDED.checksum_sha1,
                    checksum_md5 = EXCLUDED.checksum_md5,
                    content_type = EXCLUDED.content_type,
                    storage_key = EXCLUDED.storage_key,
                    uploaded_by = EXCLUDED.uploaded_by,
                    is_deleted = false,
                    updated_at = NOW()
                WHERE $12::boolean
                RETURNING id, created_at
                "#,
            ))
            .bind(repo.id)
            .bind(&path)
            .bind(&name)
            .bind(&coords.version)
            .bind(size_bytes)
            .bind(&checksum_sha256)
            .bind(&checksum_sha1)
            .bind(&checksum_md5)
            .bind(ct)
            .bind(&storage_key)
            .bind(user_id)
            .bind(republishable)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?
            // `DO UPDATE ... WHERE false` for an immutable coordinate returns no
            // row: a concurrent PUT won the race between the duplicate check above
            // and this statement. Answer it the same 409 the check itself would
            // have, rather than the 500 the bare INSERT raised (#3587). Hosted
            // publishes of this key are already decided by the locked check
            // above (#4892); this guards writers that do not take the lock.
            .ok_or_else(|| {
                AppError::Conflict("Artifact already exists".to_string()).into_response()
            })?;

        sqlx::query(
            r#"
            INSERT INTO artifact_metadata (artifact_id, format, metadata)
            VALUES ($1, 'maven', $2)
            ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2
            "#,
        )
        .bind(artifact_id)
        .bind(&file_metadata)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        // The upload hold commits with the row (GHSA-7jgx-44vm-93pr), after
        // the upsert above cleared the hold state of any earlier bytes.
        crate::services::quarantine_service::apply_upload_hold_hosted(
            &mut tx,
            repo.id,
            artifact_id,
        )
        .await
        .map_err(IntoResponse::into_response)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok((artifact_id, artifact_created))
    }
    .await;
    // The staged body is no longer needed once the publish has settled; the
    // write above consumed it inside the locked transaction.
    staged.discard().await;

    let (artifact_id, artifact_created) = match published {
        Ok(published) => published,
        Err(response) => {
            super::publish_lock::discard_unreferenced_publish_object(
                &state.db,
                &storage,
                MAVEN_PUBLISH_LOCK_NAMESPACE,
                repo.id,
                &repo.storage_backend,
                &storage_key,
            )
            .await;
            return Err(response);
        }
    };

    crate::services::scanner_service::trigger_scan_on_upload(
        &state.db,
        state.scanner_service.clone(),
        repo.id,
        artifact_id,
    )
    .await;

    crate::services::package_service::register_published_package_with_metadata(
        &state.db,
        &state.event_bus,
        crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
        repo.id,
        &package_name,
        &coords.version,
        size_bytes,
        &checksum_sha256,
        package_description.as_deref(),
        package_metadata,
    )
    .await;
    // #4633: the version's size is the total of its files, not the one file
    // the registration above kept as the representative row.
    if let Some(directory) = maven_version_directory(&path) {
        crate::services::package_service::PackageService::new(state.db.clone())
            .try_set_version_size_to_directory_total(
                repo.id,
                &package_name,
                &coords.version,
                directory,
            )
            .await;
    }

    if should_enqueue_maven_sync_tasks(&headers) {
        crate::services::peer_instance_service::PeerInstanceService::new(state.db.clone())
            .queue_push_sync_tasks(&crate::services::peer_instance_service::PublishedArtifact {
                id: artifact_id,
                repository_id: repo.id,
                path: &path,
                size_bytes,
                created_at: artifact_created,
            })
            .await;
    }

    // Update repository timestamp
    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo.id,
    )
    .execute(&state.db)
    .await;

    // The version set for this GAV just changed; drop any cached
    // maven-metadata.xml so the next GET (even within the TTL window) rebuilds
    // the aggregate and emits a fresh ETag instead of serving a stale list
    // that omits the version just published. On every replica, since every
    // one serves the index built from the rows (#6974). This deploy may also
    // have introduced a new groupId, so the repo's cached prefixes file
    // (#3382 review finding 6/9) is dropped with it.
    invalidate_maven_caches_after_delete(
        &state.db,
        repo.id,
        &[(coords.group_id.clone(), coords.artifact_id.clone())],
    )
    .await;

    info!(
        "Maven upload: {}:{}:{} ({}) to repo {}",
        coords.group_id, coords.artifact_id, coords.version, coords.extension, repo_key
    );

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .body(Body::from("Created"))
        .unwrap())
}

/// Largest body a checksum sidecar upload may carry: a SHA-512 hex digest
/// plus an `md5sum`-style filename field fits with room to spare.
const MAX_CHECKSUM_SIDECAR_BYTES: i64 = 4 * 1024;

/// The digest a checksum sidecar body names: its first whitespace-separated
/// token, lowercased, when that token is hex. Sidecars are either the bare
/// digest or the two-field `<hex>  <filename>` form.
fn sidecar_digest_token(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let token = text.split_whitespace().next()?;
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(token.to_ascii_lowercase())
}

/// Gate a `.md5`/`.sha1`/`.sha256`/`.sha512` sidecar upload on the artifact
/// it describes (#5665). Before this the sidecar was stored with no check at
/// all, so a writer could replace the `.sha1` of a released jar the jar's own
/// PUT refuses with 409, and the hosted repository served the forged value.
///
/// * No live artifact row at `base_path` (a `maven-metadata.xml` sidecar, or
///   a sidecar sent before its file): stored as before; there is nothing to
///   hold it to.
/// * The base is a release coordinate and a sidecar is already stored at
///   `storage_key` (#5678): the same value again is [`SidecarUpload::AlreadyStored`]
///   (a retried PUT after a lost response succeeds); the artifact's own digest
///   replacing a stored value that does not match it is stored (a wrong
///   sidecar uploaded before its file does not lock the release); anything
///   else is 409, exactly what re-uploading the released file answers.
/// * The body does not name the digest the artifact row stores for this
///   algorithm: 400. Maven and Gradle upload each sidecar after its file, so
///   the row is there to compare against. SHA-512 has no stored digest, so a
///   `.sha512` naming a digest is held to a hash of the stored artifact
///   (#5776), up to [`MAX_SHA512_ON_DEMAND_BYTES`]. Above that, or when the
///   artifact cannot be read, it is not compared and a stored one keeps its 409.
async fn check_checksum_sidecar_upload(
    db: &PgPool,
    storage: &dyn crate::storage::StorageBackend,
    staged: &super::repositories::GenericStagedBody,
    repo_id: Uuid,
    storage_key: &str,
    base_path: &str,
    checksum_type: ChecksumType,
) -> Result<SidecarUpload, Response> {
    use sqlx::Row;

    if MavenHandler::is_metadata(base_path) {
        return Ok(SidecarUpload::Store);
    }
    let row = sqlx::query(
        "SELECT checksum_sha256, checksum_sha1, checksum_md5, storage_key, size_bytes \
         FROM artifacts WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
    )
    .bind(repo_id)
    .bind(base_path)
    .fetch_optional(db)
    .await
    .map_err(map_db_err)?;
    let Some(row) = row else {
        return Ok(SidecarUpload::Store);
    };

    let expected: Option<String> = match checksum_type {
        ChecksumType::Sha256 => row.try_get("checksum_sha256").ok(),
        ChecksumType::Sha1 => row
            .try_get::<Option<String>, _>("checksum_sha1")
            .ok()
            .flatten(),
        ChecksumType::Md5 => row
            .try_get::<Option<String>, _>("checksum_md5")
            .ok()
            .flatten(),
        ChecksumType::Sha512 => None,
    };
    let mut expected = expected.map(|e| e.trim().to_ascii_lowercase());
    let suffix = checksum_suffix(checksum_type);
    let uploaded = if staged.size_bytes() <= MAX_CHECKSUM_SIDECAR_BYTES {
        let body = staged
            .read_all(storage)
            .await
            .map_err(|e| e.into_response())?;
        sidecar_digest_token(&body)
    } else {
        None
    };
    // Hashed at most once, and only once an upload names a digest to compare
    let mut sha512_pending = matches!(checksum_type, ChecksumType::Sha512) && uploaded.is_some();

    if !crate::services::cache_classifier::maven_coordinate_is_republishable(base_path)
        && storage
            .exists(storage_key)
            .await
            .map_err(|e| e.into_response())?
    {
        let stored = read_stored_sidecar_token(storage, storage_key).await;
        if uploaded.is_some() && uploaded == stored {
            return Ok(SidecarUpload::AlreadyStored);
        }
        if std::mem::take(&mut sha512_pending) {
            expected = stored_artifact_sha512(storage, &row).await;
        }
        let corrects_stored = expected.is_some() && uploaded == expected && stored != expected;
        if !corrects_stored {
            return Err(AppError::Conflict(format!(
                "Checksum for released artifact '{base_path}' already exists \
                 with a different value"
            ))
            .into_response());
        }
    }

    if sha512_pending {
        expected = stored_artifact_sha512(storage, &row).await;
    }
    let Some(expected) = expected else {
        return Ok(SidecarUpload::Store);
    };
    if uploaded.as_deref() != Some(expected.as_str()) {
        return Err(AppError::Validation(format!(
            "Checksum mismatch: the uploaded .{suffix} does not match the {suffix} \
             of the stored artifact '{base_path}'"
        ))
        .into_response());
    }
    Ok(SidecarUpload::Store)
}

/// Largest artifact a `.sha512` upload is checked against by hashing it (#5776)
const MAX_SHA512_ON_DEMAND_BYTES: i64 = 512 * 1024 * 1024;

/// SHA-512 of the stored artifact behind a sidecar's `artifacts` row, `None`
/// when it is over [`MAX_SHA512_ON_DEMAND_BYTES`] or cannot be read
async fn stored_artifact_sha512(
    storage: &dyn crate::storage::StorageBackend,
    row: &sqlx::postgres::PgRow,
) -> Option<String> {
    use sqlx::Row;

    let size: i64 = row.try_get("size_bytes").ok()?;
    if size > MAX_SHA512_ON_DEMAND_BYTES {
        return None;
    }
    let key: String = row.try_get("storage_key").ok()?;
    let mut stream = storage.get_stream(&key).await.ok()?;
    let mut hasher = sha2::Sha512::new();
    let mut read = 0usize;
    while let Some(chunk) = futures::StreamExt::next(&mut stream).await {
        let chunk = chunk.ok()?;
        read += chunk.len();
        if read as i64 > MAX_SHA512_ON_DEMAND_BYTES {
            return None;
        }
        hasher.update(&chunk);
    }
    Some(format!("{:x}", hasher.finalize()))
}

/// What [`check_checksum_sidecar_upload`] decided for an allowed upload.
#[derive(Debug, PartialEq, Eq)]
enum SidecarUpload {
    /// Write the uploaded sidecar.
    Store,
    /// The stored sidecar already names the uploaded digest: answer success
    /// without rewriting it (#5678).
    AlreadyStored,
}

/// The digest token of the sidecar stored at `storage_key`, `None` when it
/// cannot be read, is not a hex digest, or is larger than any real sidecar.
/// `None` never matches an upload, so an unreadable stored sidecar keeps the
/// release's 409 (fail closed) rather than being treated as identical.
async fn read_stored_sidecar_token(
    storage: &dyn crate::storage::StorageBackend,
    storage_key: &str,
) -> Option<String> {
    let limit = MAX_CHECKSUM_SIDECAR_BYTES as u64;
    if let Ok(Some(size)) = storage.stored_size(storage_key).await {
        if size > limit {
            return None;
        }
    }
    let body = storage.get(storage_key).await.ok()?;
    if body.len() as u64 > limit {
        return None;
    }
    sidecar_digest_token(&body)
}

/// Bound on the maven-metadata.xml body inspected for plugin-prefix entries.
/// Real prefix documents are a few KiB; anything larger is treated as an
/// artifact-level version index and stored row-less as before.
const MAX_PLUGIN_PREFIX_METADATA_DETECT_BYTES: i64 = 8 * 1024 * 1024;

/// The staged body when it is a group-level plugin-prefix `maven-metadata.xml`
/// (`<plugins>`), else `None` (#4916). The body is read from wherever it was
/// staged, local scratch or the repository's own backend.
///
/// Only a group-level path qualifies (#5693): a version-level
/// `maven-metadata.xml` is never a plugin-prefix mapping whatever its body.
async fn staged_plugin_prefix_document(
    path: &str,
    staged: &super::repositories::GenericStagedBody,
    storage: &dyn crate::storage::StorageBackend,
) -> Result<Option<Bytes>, Response> {
    if !crate::formats::maven::is_group_level_metadata_path(path)
        || staged.size_bytes() > MAX_PLUGIN_PREFIX_METADATA_DETECT_BYTES
    {
        return Ok(None);
    }
    let bytes = staged.read_all(storage).await.map_err(map_storage_err)?;
    Ok(
        crate::formats::maven::is_plugin_prefix_metadata_document(&String::from_utf8_lossy(&bytes))
            .then_some(bytes),
    )
}

/// The plugin-prefix document this hosted repository already stores at
/// `path`, read the way the download handler reads it: the repo-scoped key
/// first, then the attribution-gated legacy flat key.
async fn read_hosted_stored_metadata(
    state: &SharedState,
    repo: &RepoInfo,
    storage: &dyn crate::storage::StorageBackend,
    path: &str,
) -> Option<Bytes> {
    if let Some(scoped_key) = crate::storage::StorageKeyScheme::from_env().scoped_read_key(
        &repo.storage_backend,
        "maven",
        repo.id,
        path,
    ) {
        if let Ok(content) = storage.get(&scoped_key).await {
            return Some(content);
        }
    }
    let flat_key = format!("maven/{}", path);
    if crate::services::maven_flat_attribution::flat_key_readable(
        &state.db,
        repo.id,
        &repo.storage_backend,
        &flat_key,
    )
    .await
    {
        if let Ok(content) = storage.get(&flat_key).await {
            return Some(content);
        }
    }
    None
}

/// Publish a group-level Maven plugin-prefix `maven-metadata.xml` as a normal
/// artifact (#4916).
///
/// This document is the only record of the prefix -> artifactId mapping; a
/// peer cannot regenerate it from the replicated versioned artifacts the way
/// it regenerates an artifact-level version index. Give it a row and queue it
/// like any other upload so the mapping reaches every push peer.
#[allow(clippy::too_many_arguments)]
async fn publish_plugin_prefix_metadata(
    state: &SharedState,
    repo: &RepoInfo,
    path: &str,
    document: Bytes,
    storage_key: &str,
    storage: &Arc<dyn crate::storage::StorageBackend>,
    user_id: Uuid,
    headers: &HeaderMap,
) -> Result<Response, Response> {
    let replication = super::is_replication_request(headers);
    let normalized = path.trim_start_matches('/');
    let group_path = normalized
        .strip_suffix("/maven-metadata.xml")
        .unwrap_or(normalized);
    let group_id = group_path.replace('/', ".");
    let name = if group_id.is_empty() {
        "maven-metadata.xml".to_string()
    } else {
        group_id.clone()
    };

    super::publish_quota::preflight_publish_quota(
        &state.db,
        repo.id,
        super::publish_quota::PublishAt::Path(path),
        document.len() as i64,
    )
    .await?;

    let mut tx =
        begin_maven_publish(&state.db, repo.id, &repo.storage_backend, storage_key).await?;
    let published: Result<(Uuid, i64), Response> = async {
        // A replicated mapping is merged into the one this peer already
        // holds instead of replacing it: the peer may carry prefixes the
        // source does not (a plugin deployed here, or by another peer). The
        // incoming entries win a prefix collision. When the incoming document
        // already covers every stored prefix it is stored byte for byte.
        // A client deploy is authoritative as before: Maven itself merges the
        // group document before uploading it.
        let body = if replication {
            match read_hosted_stored_metadata(state, repo, storage.as_ref(), path).await {
                Some(existing) => crate::formats::maven::merge_replicated_plugin_prefix_metadata(
                    &String::from_utf8_lossy(&document),
                    &String::from_utf8_lossy(&existing),
                )
                .map(Bytes::from)
                .unwrap_or_else(|| document.clone()),
                None => document.clone(),
            }
        } else {
            document.clone()
        };
        let size_bytes = body.len() as i64;
        let digests = {
            let mut hasher = crate::services::artifact_service::MultiHasher::new();
            hasher.update(&body);
            hasher.finalize()
        };
        storage
            .put(storage_key, body)
            .await
            .map_err(map_storage_err)?;

        super::publish_quota::admit_publish_in_tx(&mut tx, &state.db, repo.id, path, size_bytes)
            .await?;

        // NO-UPLOAD-HOLD: what this writer stores, the group's validated
        // plugin-prefix document, is never held, even on a first write.
        // Admin and scan-policy holds carry no expiry, so the reset keeps
        // them. For other bytes the reset clears a release or a timed hold
        // that had run out, and lapses a running timed hold in place;
        // nothing is applied after it, as for a first write of this row
        // (GHSA-7jgx-44vm-93pr).
        let artifact_id: Uuid = sqlx::query_scalar(concat!(
            r#"
            INSERT INTO artifacts (
                repository_id, path, name, version, size_bytes,
                checksum_sha256, checksum_sha1, checksum_md5,
                content_type, storage_key, uploaded_by
            )
            VALUES ($1, $2, $3, NULL, $4, $5, $6, $7, $8, $9, $10)
            ON CONFLICT (repository_id, path) DO UPDATE SET "#,
            crate::services::quarantine_service::upsert_hold_reset_sql!(),
            r#"
                name = EXCLUDED.name,
                version = EXCLUDED.version,
                size_bytes = EXCLUDED.size_bytes,
                checksum_sha256 = EXCLUDED.checksum_sha256,
                checksum_sha1 = EXCLUDED.checksum_sha1,
                checksum_md5 = EXCLUDED.checksum_md5,
                content_type = EXCLUDED.content_type,
                storage_key = EXCLUDED.storage_key,
                uploaded_by = EXCLUDED.uploaded_by,
                is_deleted = false,
                updated_at = NOW()
            RETURNING id
            "#,
        ))
        .bind(repo.id)
        .bind(path)
        .bind(&name)
        .bind(size_bytes)
        .bind(&digests.sha256)
        .bind(&digests.sha1)
        .bind(&digests.md5)
        .bind(content_type_for_path(path))
        .bind(storage_key)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let metadata = serde_json::json!({
            "groupId": group_id,
            "pluginPrefixMetadata": true,
        });
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
             VALUES ($1, 'maven', $2) \
             ON CONFLICT (artifact_id) DO UPDATE SET \
                 format = EXCLUDED.format, metadata = EXCLUDED.metadata",
        )
        .bind(artifact_id)
        .bind(&metadata)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok((artifact_id, size_bytes))
    }
    .await;

    let (artifact_id, size_bytes) = match published {
        Ok(published) => published,
        Err(response) => {
            super::publish_lock::discard_unreferenced_publish_object(
                &state.db,
                storage,
                MAVEN_PUBLISH_LOCK_NAMESPACE,
                repo.id,
                &repo.storage_backend,
                storage_key,
            )
            .await;
            return Err(response);
        }
    };

    if should_enqueue_maven_sync_tasks(headers) {
        crate::services::peer_instance_service::PeerInstanceService::new(state.db.clone())
            .queue_push_sync_tasks(&crate::services::peer_instance_service::PublishedArtifact {
                id: artifact_id,
                repository_id: repo.id,
                path,
                size_bytes,
                created_at: chrono::Utc::now(),
            })
            .await;
    }

    let _ = sqlx::query("UPDATE repositories SET updated_at = NOW() WHERE id = $1")
        .bind(repo.id)
        .execute(&state.db)
        .await;

    info!(
        "Maven plugin-prefix metadata: group {} ({}) to repo {}",
        group_id, path, repo.key
    );

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .body(Body::from("Created"))
        .unwrap())
}

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod tests {
    use super::*;

    /// The body of `serve_artifact`, for the structural pins below. Scoped to
    /// the function so an unrelated helper elsewhere in the file cannot satisfy
    /// (or trip) them.
    fn serve_artifact_body() -> &'static str {
        let src = include_str!("maven.rs");
        let start = src
            .find("async fn serve_artifact(")
            .expect("serve_artifact must exist");
        let end = src[start + 1..]
            .find("\nasync fn ")
            .map(|p| start + 1 + p)
            .unwrap_or(src.len());
        &src[start..end]
    }

    /// A virtual Maven GET must read its member list ONCE.
    ///
    /// The dependency-confusion guard and the serve walk both need it. Each
    /// used to fetch its own copy, so every request to a virtual repository
    /// paid two identical `virtual_repo_members` round trips, on the hottest
    /// route in the handler. Both `virtual_non_remote_owns_maven_gav` and
    /// `authorized_virtual_members` fetch internally, so naming either of them
    /// here reintroduces the second query; the `_in` / `try_authorize_` forms
    /// take the list the caller already has.
    #[test]
    fn serve_artifact_reads_virtual_members_once_per_request() {
        let body = serve_artifact_body();
        assert_eq!(
            body.matches("fetch_virtual_members(").count(),
            1,
            "serve_artifact must read the member list exactly once per request"
        );
        assert!(
            !body.contains("virtual_non_remote_owns_maven_gav("),
            "the shadowing guard must take the already-fetched members, not fetch its own"
        );
        assert!(
            !body.contains("authorized_virtual_members("),
            "the serve walk must authorize the already-fetched members, not fetch them again"
        );
    }

    /// A Remote or Virtual repository must not pay the `artifacts` lookup.
    ///
    /// Neither owns rows in that table (a proxy caches into the package
    /// catalog, a virtual owns no bytes at all), so the exact-path query and
    /// the SNAPSHOT resolution under it can only ever miss. Gating them on the
    /// two hosted types is what keeps those 1-2 pool acquires off the proxied
    /// and aggregated download paths; widening the gate back out puts them
    /// straight back on.
    #[test]
    fn serve_artifact_skips_the_artifacts_lookup_unless_the_repo_is_hosted() {
        let body = serve_artifact_body();
        let gate = body
            .find("let artifact = if repo.repo_type == RepositoryType::Local")
            .expect("the artifacts lookup must be gated on the hosted repo types");
        let query = body
            .find("FROM artifacts")
            .expect("serve_artifact must still have an artifacts lookup");
        assert!(
            gate < query,
            "the hosted-only gate must come BEFORE the artifacts query"
        );
        // The same two types `checksum_compute_eligible` admits, and no others.
        assert!(!checksum_compute_eligible(RepositoryType::Remote.as_str()));
        assert!(!checksum_compute_eligible(RepositoryType::Virtual.as_str()));
    }

    // -----------------------------------------------------------------------
    // checksum_compute_eligible (#1599): which repo types do a DB checksum
    // lookup vs proxy/resolve-per-member.
    // -----------------------------------------------------------------------

    /// #3667: the Maven metadata cache surfaces a load failure as
    /// `Arc<String>` and the handler returned it as a plain-text 500 body.
    /// Drives `metadata_cache_error_response`, the builder the handler's
    /// `map_err` calls: the envelope stays plain text, the message is
    /// stabilised, and a saturated pool is shed to 503 like every other
    /// converted site (#2083).
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    // streaming-invariant: test exempt — a small plain-text error body is not
    // an artifact path (#1608).
    async fn test_metadata_cache_db_error_body_carries_no_driver_text_3667() {
        let err: Arc<String> = Arc::new(
            r#"error returned from database: invalid byte sequence for encoding "UTF8": 0x00"#
                .to_string(),
        );
        let response = metadata_cache_error_response(&err);

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("invalid byte sequence") && !text.contains("UTF8"),
            "the metadata 500 leaked the driver message: {text}"
        );
        assert_eq!(text, "Database operation failed");

        let pool: Arc<String> =
            Arc::new("pool timed out while waiting for an open connection".into());
        let response = metadata_cache_error_response(&pool);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn test_checksum_compute_eligible_local_and_staging() {
        // Hosted repos store artifacts in the `artifacts` table, so the DB
        // checksum lookup is valid for them.
        assert!(checksum_compute_eligible(RepositoryType::Local.as_str()));
        assert!(checksum_compute_eligible(RepositoryType::Staging.as_str()));
    }

    #[test]
    fn test_checksum_compute_eligible_remote_skips_db_lookup() {
        // Remote repos are pull-through caches; their artifacts are not in the
        // `artifacts` table, so the DB lookup must be skipped (it always fails)
        // and the request proxied upstream instead. Regression guard for #1599.
        assert!(!checksum_compute_eligible(RepositoryType::Remote.as_str()));
    }

    #[test]
    fn test_checksum_compute_eligible_virtual_resolved_per_member() {
        // A virtual repo itself owns no artifacts; it is resolved per-member,
        // so the top-level DB lookup must be skipped.
        assert!(!checksum_compute_eligible(RepositoryType::Virtual.as_str()));
    }

    #[test]
    fn test_checksum_compute_eligible_unknown_type_skips_lookup() {
        // Defensive: an unrecognized repo_type string must not trigger a DB
        // checksum lookup.
        assert!(!checksum_compute_eligible("bogus"));
    }

    #[test]
    fn test_virtual_member_compute_branch_matches_hosted() {
        // The virtual-member loop computes checksums only for hosted members
        // (Local/Staging) and proxies for Remote members (#1599). This mirrors
        // the branch condition used in `download`.
        assert!(RepositoryType::Local.is_hosted());
        assert!(RepositoryType::Staging.is_hosted());
        assert!(!RepositoryType::Remote.is_hosted());
        assert!(!RepositoryType::Virtual.is_hosted());
    }

    fn sample_coords() -> MavenCoordinates {
        MavenCoordinates {
            group_id: "com.example".to_string(),
            artifact_id: "demo".to_string(),
            version: "1.0.0".to_string(),
            extension: "pom".to_string(),
            classifier: None,
        }
    }

    #[test]
    fn test_maven_package_name_uses_group_and_artifact() {
        let coords =
            MavenHandler::parse_coordinates("org/example/ak/maven/ak-core/1.0.0/ak-core-1.0.0.jar")
                .unwrap();

        assert_eq!(maven_package_name(&coords), "org.example.ak.maven:ak-core");
    }

    #[test]
    fn test_maven_package_catalog_metadata_carries_pom_fields() {
        let coords = sample_coords();
        let metadata = serde_json::json!({
            "name": "Demo",
            "description": "Catalog metadata test",
            "url": "https://example.test/demo",
            "dependencies": [
                {"groupId": "com.example", "artifactId": "dep", "version": "1.0.0"}
            ],
            "files": [{"path": "ignored-by-package-catalog"}]
        });

        let catalog = build_maven_package_catalog_metadata(&coords, &metadata);

        assert_eq!(catalog["format"], "maven");
        assert_eq!(catalog["groupId"], "com.example");
        assert_eq!(catalog["artifactId"], "demo");
        assert_eq!(catalog["description"], "Catalog metadata test");
        assert!(catalog.get("files").is_none());
    }

    // -----------------------------------------------------------------------
    // parse_metadata_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_metadata_path_valid_simple() {
        let result = parse_metadata_path("com/example/my-lib/maven-metadata.xml");
        assert_eq!(
            result,
            Some(("com.example".to_string(), "my-lib".to_string()))
        );
    }

    #[test]
    fn test_parse_metadata_path_deep_group() {
        let result = parse_metadata_path("org/apache/commons/commons-lang3/maven-metadata.xml");
        assert_eq!(
            result,
            Some((
                "org.apache.commons".to_string(),
                "commons-lang3".to_string()
            ))
        );
    }

    #[test]
    fn test_parse_metadata_path_leading_slash() {
        let result = parse_metadata_path("/com/google/guava/guava/maven-metadata.xml");
        assert_eq!(
            result,
            Some(("com.google.guava".to_string(), "guava".to_string()))
        );
    }

    #[test]
    fn test_parse_metadata_path_not_metadata() {
        let result = parse_metadata_path("com/example/my-lib/1.0.0/my-lib-1.0.0.jar");
        assert_eq!(result, None);
    }

    #[test]
    fn test_parse_metadata_path_too_short() {
        let result = parse_metadata_path("maven-metadata.xml");
        assert_eq!(result, None);
    }

    #[test]
    fn test_parse_metadata_path_two_parts_only() {
        // groupSegment/artifactId/maven-metadata.xml minimum
        let result = parse_metadata_path("com/my-lib/maven-metadata.xml");
        assert_eq!(result, Some(("com".to_string(), "my-lib".to_string())));
    }

    #[test]
    fn test_parse_metadata_path_version_level_snapshot() {
        let result = parse_metadata_path("com/test/artifacthub/0.0.1-SNAPSHOT/maven-metadata.xml");
        assert_eq!(result, None);
    }

    // -----------------------------------------------------------------------
    // .sha1 sidecar parsing (GHSA-qxv7-p3mq-88fv)
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_maven_sha1_sidecar_bare_and_two_field() {
        use crate::services::proxy_service::CacheCommitDigest;

        let sha = "a".repeat(40);
        // Bare digest (Central's shape).
        assert_eq!(
            parse_maven_sha1_sidecar(sha.as_bytes()),
            Some(CacheCommitDigest::Sha1Hex(sha.clone()))
        );
        // Two-field `md5sum`-style: `<hex>  <filename>` — only the digest
        // token is authoritative.
        let two_field = format!("{sha}  my-lib-1.0.0.jar\n");
        assert_eq!(
            parse_maven_sha1_sidecar(two_field.as_bytes()),
            Some(CacheCommitDigest::Sha1Hex(sha))
        );
    }

    #[test]
    fn test_parse_maven_sha1_sidecar_rejects_non_canonical() {
        // Uppercase hex is not the canonical form the gate compares.
        assert_eq!(parse_maven_sha1_sidecar("A".repeat(40).as_bytes()), None);
        // Wrong length (SHA-256 pasted into a .sha1, truncation).
        assert_eq!(parse_maven_sha1_sidecar("a".repeat(64).as_bytes()), None);
        assert_eq!(parse_maven_sha1_sidecar(b"abc123"), None);
        // Empty / non-UTF-8 bodies have no enforceable digest.
        assert_eq!(parse_maven_sha1_sidecar(b""), None);
        assert_eq!(parse_maven_sha1_sidecar(&[0xff, 0xfe, 0x00]), None);
    }

    #[test]
    fn test_parse_maven_sha1_sidecar_snapshot_and_sidecar_paths_are_not_gated() {
        // The path-level eligibility rules behind resolve_maven_sha1_sidecar:
        // checksum sidecars and maven-metadata are skipped by the catalog's
        // own package-name rule, and -SNAPSHOT versions are mutable, so
        // gating them could pin a stale sidecar against a re-deployed body.
        assert!(
            crate::services::proxy_service::maven_proxy_package_name(
                "com/example/my-lib/1.0.0/my-lib-1.0.0.jar.sha1"
            )
            .is_none(),
            "a .sha1 request itself must never be sidecar-gated"
        );
        assert!(
            crate::services::proxy_service::maven_proxy_package_name(
                "com/example/my-lib/maven-metadata.xml"
            )
            .is_none(),
            "maven-metadata.xml must never be sidecar-gated"
        );
        assert!(
            crate::services::proxy_service::maven_proxy_package_name(
                "com/example/my-lib/1.0.0/my-lib-1.0.0.jar"
            )
            .is_some(),
            "a release jar IS eligible for sidecar gating"
        );
    }

    #[test]
    fn test_parse_metadata_path_version_level_release() {
        let result = parse_metadata_path("com/example/my-lib/1.0.0/maven-metadata.xml");
        assert_eq!(result, None);
    }

    #[test]
    fn test_parse_metadata_path_version_level_complex() {
        let result = parse_metadata_path(
            "org/apache/commons/commons-lang3/3.12.0-SNAPSHOT/maven-metadata.xml",
        );
        assert_eq!(result, None);
    }

    #[test]
    fn test_parse_metadata_path_artifact_level_still_works() {
        let result = parse_metadata_path("com/example/my-lib/maven-metadata.xml");
        assert_eq!(
            result,
            Some(("com.example".to_string(), "my-lib".to_string())),
        );
    }

    // -----------------------------------------------------------------------
    // parse_checksum_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_checksum_path_sha1() {
        let result = parse_checksum_path("com/example/my-lib/1.0/my-lib-1.0.jar.sha1");
        assert!(result.is_some());
        let (base, ct) = result.unwrap();
        assert_eq!(base, "com/example/my-lib/1.0/my-lib-1.0.jar");
        assert!(matches!(ct, ChecksumType::Sha1));
    }

    #[test]
    fn test_parse_checksum_path_md5() {
        let result = parse_checksum_path("com/example/my-lib/1.0/my-lib-1.0.jar.md5");
        assert!(result.is_some());
        let (base, ct) = result.unwrap();
        assert_eq!(base, "com/example/my-lib/1.0/my-lib-1.0.jar");
        assert!(matches!(ct, ChecksumType::Md5));
    }

    #[test]
    fn test_parse_checksum_path_sha256() {
        let result = parse_checksum_path("com/example/my-lib/1.0/my-lib-1.0.pom.sha256");
        assert!(result.is_some());
        let (base, ct) = result.unwrap();
        assert_eq!(base, "com/example/my-lib/1.0/my-lib-1.0.pom");
        assert!(matches!(ct, ChecksumType::Sha256));
    }

    #[test]
    fn test_parse_checksum_path_sha512() {
        let result = parse_checksum_path("com/example/my-lib/1.0/my-lib-1.0.jar.sha512");
        assert!(result.is_some());
        let (base, ct) = result.unwrap();
        assert_eq!(base, "com/example/my-lib/1.0/my-lib-1.0.jar");
        assert!(matches!(ct, ChecksumType::Sha512));
    }

    #[test]
    fn test_parse_checksum_path_no_checksum_suffix() {
        let result = parse_checksum_path("com/example/my-lib/1.0/my-lib-1.0.jar");
        assert!(result.is_none());
    }

    #[test]
    fn test_parse_checksum_metadata_sha1() {
        let result = parse_checksum_path("com/example/lib/maven-metadata.xml.sha1");
        assert!(result.is_some());
        let (base, ct) = result.unwrap();
        assert_eq!(base, "com/example/lib/maven-metadata.xml");
        assert!(matches!(ct, ChecksumType::Sha1));
    }

    #[test]
    fn test_parse_checksum_group_level_plugin_metadata_sha1() {
        let result = parse_checksum_path("org/codehaus/mojo/maven-metadata.xml.sha1");
        assert!(result.is_some());
        let (base, ct) = result.unwrap();
        assert_eq!(base, "org/codehaus/mojo/maven-metadata.xml");
        assert!(matches!(ct, ChecksumType::Sha1));
        assert_eq!(
            parse_metadata_path(base),
            Some(("org.codehaus".to_string(), "mojo".to_string()))
        );
    }

    // -----------------------------------------------------------------------
    // content_type_for_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_content_type_pom() {
        assert_eq!(content_type_for_path("artifact.pom"), "text/xml");
    }

    #[test]
    fn test_content_type_xml() {
        assert_eq!(content_type_for_path("maven-metadata.xml"), "text/xml");
    }

    #[test]
    fn test_content_type_jar() {
        assert_eq!(
            content_type_for_path("my-lib-1.0.jar"),
            "application/java-archive"
        );
    }

    #[test]
    fn test_content_type_war() {
        assert_eq!(
            content_type_for_path("webapp-1.0.war"),
            "application/java-archive"
        );
    }

    #[test]
    fn test_content_type_other() {
        assert_eq!(
            content_type_for_path("artifact.tar.gz"),
            "application/octet-stream"
        );
    }

    #[test]
    fn test_content_type_txt() {
        assert_eq!(
            content_type_for_path("notes.txt"),
            "application/octet-stream"
        );
    }

    #[test]
    fn test_content_type_asc() {
        assert_eq!(content_type_for_path("artifact.jar.asc"), "text/plain");
    }

    #[test]
    fn test_content_type_ear() {
        assert_eq!(
            content_type_for_path("app-1.0.ear"),
            "application/java-archive"
        );
    }

    // -----------------------------------------------------------------------
    // compute_checksum
    // -----------------------------------------------------------------------

    #[test]
    fn test_compute_checksum_sha256() {
        let data = b"hello maven";
        let result = compute_checksum(data, ChecksumType::Sha256);
        assert_eq!(result.len(), 64);
        assert!(result.chars().all(|c| c.is_ascii_hexdigit()));

        // Verify determinism
        let result2 = compute_checksum(data, ChecksumType::Sha256);
        assert_eq!(result, result2);
    }

    #[test]
    fn test_compute_checksum_sha512() {
        let data = b"hello maven";
        let result = compute_checksum(data, ChecksumType::Sha512);
        assert_eq!(result.len(), 128); // SHA-512 produces 128 hex chars
        assert!(result.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_compute_checksum_sha1() {
        let data = b"hello maven";
        let result = compute_checksum(data, ChecksumType::Sha1);
        assert_eq!(result.len(), 40); // SHA-1 produces 40 hex chars
        assert!(result.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_compute_checksum_md5() {
        let data = b"hello maven";
        let result = compute_checksum(data, ChecksumType::Md5);
        assert_eq!(result.len(), 32); // MD5 produces 32 hex chars
        assert!(result.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_compute_checksum_empty_data() {
        let data: &[u8] = b"";
        let sha256 = compute_checksum(data, ChecksumType::Sha256);
        let sha1 = compute_checksum(data, ChecksumType::Sha1);
        let md5 = compute_checksum(data, ChecksumType::Md5);

        // Well-known hashes for empty data
        assert_eq!(
            sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(md5, "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn test_compute_checksum_different_types_differ() {
        let data = b"test";
        let sha256 = compute_checksum(data, ChecksumType::Sha256);
        let sha1 = compute_checksum(data, ChecksumType::Sha1);
        let md5 = compute_checksum(data, ChecksumType::Md5);

        assert_ne!(sha256, sha1);
        assert_ne!(sha256, md5);
        assert_ne!(sha1, md5);
    }

    #[test]
    fn test_virtual_plugin_metadata_checksum_uses_merged_xml() {
        let member_a = r#"<metadata>
  <plugins>
    <plugin>
      <name>Mojo Plugin A</name>
      <prefix>a</prefix>
      <artifactId>a-maven-plugin</artifactId>
    </plugin>
  </plugins>
</metadata>
"#
        .to_string();
        let member_b = r#"<metadata>
  <plugins>
    <plugin>
      <name>Mojo Plugin B</name>
      <prefix>b</prefix>
      <artifactId>b-maven-plugin</artifactId>
    </plugin>
  </plugins>
</metadata>
"#
        .to_string();

        let merged =
            crate::formats::maven::merge_plugin_prefix_metadata(&[member_a.clone(), member_b])
                .unwrap();
        let merged_sha1 = compute_checksum(merged.as_bytes(), ChecksumType::Sha1);

        assert_eq!(merged_sha1.len(), 40);
        assert!(merged.contains("<prefix>a</prefix>"));
        assert!(merged.contains("<prefix>b</prefix>"));
        assert_ne!(
            merged_sha1,
            compute_checksum(member_a.as_bytes(), ChecksumType::Sha1)
        );
    }

    // -----------------------------------------------------------------------
    // RepoInfo
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // build_maven_storage_key
    // -----------------------------------------------------------------------

    /// Build the LEGACY flat Maven storage key from a raw path — the shape
    /// used on repo-isolated (filesystem) backends and under
    /// `STORAGE_KEY_SCHEME=flat`. Cloud writes under the default repo-scoped
    /// scheme use `StorageKeyScheme::write_key` instead (#2624).
    fn build_maven_storage_key(path: &str) -> String {
        format!("maven/{}", path)
    }

    #[test]
    fn test_build_maven_storage_key_jar() {
        assert_eq!(
            build_maven_storage_key("com/example/lib/1.0/lib-1.0.jar"),
            "maven/com/example/lib/1.0/lib-1.0.jar"
        );
    }

    #[test]
    fn test_build_maven_storage_key_pom() {
        assert_eq!(
            build_maven_storage_key(
                "org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.pom"
            ),
            "maven/org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.pom"
        );
    }

    #[test]
    fn test_build_maven_storage_key_starts_with_maven() {
        let key = build_maven_storage_key("com/example/lib.jar");
        assert!(key.starts_with("maven/"));
    }

    #[test]
    fn test_build_maven_storage_key_metadata() {
        assert_eq!(
            build_maven_storage_key("com/example/lib/maven-metadata.xml"),
            "maven/com/example/lib/maven-metadata.xml"
        );
    }

    #[test]
    fn test_build_maven_storage_key_checksum() {
        assert_eq!(
            build_maven_storage_key("com/example/lib/1.0/lib-1.0.jar.sha1"),
            "maven/com/example/lib/1.0/lib-1.0.jar.sha1"
        );
    }

    // -----------------------------------------------------------------------
    // RepoInfo
    // -----------------------------------------------------------------------

    #[test]
    fn test_repo_info_construction() {
        let id = uuid::Uuid::new_v4();
        let repo = RepoInfo {
            id,
            key: String::new(),
            storage_path: "/data/maven".to_string(),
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
            storage_path: "/cache/maven".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "remote".to_string(),
            upstream_url: Some("https://repo1.maven.org/maven2".to_string()),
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
            Some("https://repo1.maven.org/maven2")
        );
    }

    // -----------------------------------------------------------------------
    // resolve_maven_repo — shared repo cache fast path (#3778)
    // -----------------------------------------------------------------------

    /// An entry as `repo_visibility_middleware` would cache it, with the
    /// enforcement surface set AWAY from the defaults so a resolver that
    /// silently defaulted them fails here (that direction fails the gates
    /// open).
    fn cached_maven_repo_entry(repo_id: uuid::Uuid, format: &str) -> crate::api::CachedRepo {
        crate::api::CachedRepo {
            id: repo_id,
            format: format.to_string(),
            repo_type: "remote".to_string(),
            upstream_url: Some("https://repo1.maven.org/maven2".to_string()),
            storage_path: "/cache/maven".to_string(),
            storage_backend: "filesystem".to_string(),
            visibility: crate::models::repository::RepositoryVisibility::Public,
            index_upstream_url: None,
            promotion_only: true,
            age_gate_enabled: true,
            age_gate_min_age_days: 14,
            age_gate_mode: "first_seen".to_string(),
            curation_enabled: true,
            curation_default_action: "review".to_string(),
        }
    }

    async fn seeded_repo_cache(key: &str, entry: crate::api::CachedRepo) -> crate::api::RepoCache {
        let cache = crate::api::RepoCache::default();
        cache
            .write()
            .await
            .insert(key.to_string(), (entry, std::time::Instant::now()));
        cache
    }
    #[tokio::test]
    async fn test_resolve_maven_repo_cache_hit_never_touches_db_3778() {
        // A pool that fails any query: if the cache path touches the DB, this
        // errors instead of resolving.
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid/").expect("lazy pool");
        let cache = seeded_repo_cache(
            "maven-central",
            cached_maven_repo_entry(uuid::Uuid::new_v4(), "maven"),
        )
        .await;
        let repo_id = cache.read().await.get("maven-central").unwrap().0.id;

        let repo = resolve_maven_repo(&pool, "maven-central", &cache)
            .await
            .expect("a fresh cache entry must resolve without the DB");
        assert_eq!(repo.id, repo_id);
        assert_eq!(repo.key, "maven-central");
        assert_eq!(repo.repo_type, "remote");
        assert_eq!(
            repo.upstream_url.as_deref(),
            Some("https://repo1.maven.org/maven2")
        );
        assert!(repo.promotion_only);
        assert!(repo.age_gate_enabled);
        assert_eq!(repo.age_gate_min_age_days, 14);
        assert_eq!(repo.age_gate_mode, "first_seen");
        assert!(repo.curation_enabled);
        assert_eq!(repo.curation_default_action, "review");
    }

    #[tokio::test]
    async fn test_resolve_maven_repo_cache_accepts_gradle_format_3778() {
        // `gradle`-format repositories share the Maven handler (the DB path
        // accepts both via `expected_formats`).
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid/").expect("lazy pool");
        let cache = seeded_repo_cache(
            "gradle-plugins",
            cached_maven_repo_entry(uuid::Uuid::new_v4(), "gradle"),
        )
        .await;
        let repo = resolve_maven_repo(&pool, "gradle-plugins", &cache)
            .await
            .expect("a gradle-format entry must resolve on the Maven surface");
        assert_eq!(repo.format, "gradle");
    }

    #[tokio::test]
    async fn test_resolve_maven_repo_cache_rejects_wrong_format_3778() {
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid/").expect("lazy pool");
        let cache = seeded_repo_cache(
            "npm-proxy",
            cached_maven_repo_entry(uuid::Uuid::new_v4(), "npm"),
        )
        .await;
        let err = resolve_maven_repo(&pool, "npm-proxy", &cache)
            .await
            .err()
            .expect("a non-Maven entry must be rejected");
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(err.into_body(), 1 << 20)
            .await
            .expect("error body");
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("Repository 'npm-proxy' is not a Maven repository (format: npm)"),
            "the cache path must answer byte-identically to the DB path: {text}"
        );
    }

    #[tokio::test]
    async fn test_resolve_maven_repo_stale_entry_falls_back_to_db_3778() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "remote", "maven").await;

        // An expired cache entry (inserted 2 minutes ago, TTL is 60s) must
        // not be served — the resolver falls back to the DB row.
        let cache = crate::api::RepoCache::default();
        let mut entry = cached_maven_repo_entry(uuid::Uuid::new_v4(), "maven");
        entry.upstream_url = Some("https://stale.example.invalid/".to_string());
        cache.write().await.insert(
            repo_key.clone(),
            (
                entry,
                std::time::Instant::now() - std::time::Duration::from_secs(120),
            ),
        );

        let repo = resolve_maven_repo(&pool, &repo_key, &cache)
            .await
            .expect("stale entry must fall back to the DB");
        assert_eq!(repo.id, repo_id, "the DB row, not the stale entry");
        assert!(
            repo.upstream_url.as_deref() != Some("https://stale.example.invalid/"),
            "a stale entry must never be served"
        );

        tdh::cleanup(&pool, repo_id, uuid::Uuid::nil()).await;
    }

    // -----------------------------------------------------------------------
    // snapshot_like_pattern
    // -----------------------------------------------------------------------

    #[test]
    fn test_snapshot_like_pattern_jar() {
        let result = snapshot_like_pattern(
            "com/test/artifacthub/0.0.1-SNAPSHOT/artifacthub-0.0.1-SNAPSHOT.jar",
        );
        assert_eq!(
            result,
            Some("com/test/artifacthub/0.0.1-SNAPSHOT/artifacthub-0.0.1-%.jar".to_string())
        );
    }

    #[test]
    fn test_snapshot_like_pattern_pom() {
        let result =
            snapshot_like_pattern("com/example/mylib/1.0.0-SNAPSHOT/mylib-1.0.0-SNAPSHOT.pom");
        assert_eq!(
            result,
            Some("com/example/mylib/1.0.0-SNAPSHOT/mylib-1.0.0-%.pom".to_string())
        );
    }

    #[test]
    fn test_snapshot_like_pattern_with_classifier() {
        let result =
            snapshot_like_pattern("com/example/lib/2.0-SNAPSHOT/lib-2.0-SNAPSHOT-sources.jar");
        assert_eq!(
            result,
            Some("com/example/lib/2.0-SNAPSHOT/lib-2.0-%-sources.jar".to_string())
        );
    }

    #[test]
    fn test_snapshot_like_pattern_non_snapshot_returns_none() {
        let result = snapshot_like_pattern("com/example/lib/1.0.0/lib-1.0.0.jar");
        assert_eq!(result, None);
    }

    #[test]
    fn test_snapshot_like_pattern_metadata_returns_none() {
        // maven-metadata.xml does not contain -SNAPSHOT in the filename
        let result = snapshot_like_pattern("com/example/lib/1.0.0-SNAPSHOT/maven-metadata.xml");
        assert_eq!(result, None);
    }

    #[test]
    fn test_snapshot_like_pattern_leading_slash() {
        let result = snapshot_like_pattern("/com/test/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar");
        assert_eq!(
            result,
            Some("com/test/lib/1.0-SNAPSHOT/lib-1.0-%.jar".to_string())
        );
    }

    #[test]
    fn test_snapshot_like_pattern_deep_group() {
        let result = snapshot_like_pattern(
            "org/apache/commons/commons-lang3/3.12.0-SNAPSHOT/commons-lang3-3.12.0-SNAPSHOT.jar",
        );
        assert_eq!(
            result,
            Some(
                "org/apache/commons/commons-lang3/3.12.0-SNAPSHOT/commons-lang3-3.12.0-%.jar"
                    .to_string()
            )
        );
    }

    /// Regression: user-supplied `%` and `_` characters in the request path
    /// must NOT be passed through as SQL LIKE wildcards. An attacker crafting
    /// a request like `com/x/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT%.jar` could
    /// otherwise match arbitrary timestamped artifacts whose filenames have
    /// any content after the (legitimate) wildcard segment, instead of only
    /// the exact `.jar` extension. With a `repository_id` constraint the
    /// blast radius is bounded to a single repo, but it still serves the
    /// wrong artifact and discloses the existence of unrelated rows.
    ///
    /// Expected behavior: literal `%` / `_` in user input must be escaped so
    /// the resulting LIKE pattern only contains intentional wildcards. The
    /// returned pattern must be paired with an `ESCAPE '\'` clause in the SQL.
    #[test]
    fn test_snapshot_like_pattern_escapes_user_wildcard_percent() {
        // Attacker appends a literal `%` so the LIKE matches any suffix.
        let result = snapshot_like_pattern("com/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT%.jar");
        // The single intentional wildcard introduced by the helper (replacing
        // `-SNAPSHOT` with `-%`) is allowed; any `%` originating from user
        // input must be escaped with a backslash so it matches a literal `%`.
        assert_eq!(
            result,
            Some("com/example/lib/1.0-SNAPSHOT/lib-1.0-%\\%.jar".to_string()),
            "user-supplied `%` must be escaped, not passed through as a wildcard"
        );
    }

    #[test]
    fn test_snapshot_like_pattern_escapes_user_wildcard_underscore() {
        // `_` is a single-character LIKE wildcard; user input must not be
        // able to introduce one. Filename keeps the legitimate `-SNAPSHOT`
        // token but adds a `_` that an attacker controls.
        let result = snapshot_like_pattern("com/example/lib/1.0-SNAPSHOT/lib_-1.0-SNAPSHOT.jar");
        assert_eq!(
            result,
            Some("com/example/lib/1.0-SNAPSHOT/lib\\_-1.0-%.jar".to_string()),
            "user-supplied `_` must be escaped, not passed through as a wildcard"
        );
    }

    #[test]
    fn test_snapshot_like_pattern_escapes_user_backslash() {
        // The escape character itself must also be escaped to avoid breaking
        // the ESCAPE '\' contract.
        let result =
            snapshot_like_pattern("com/example/lib/1.0-SNAPSHOT/lib\\path-1.0-SNAPSHOT.jar");
        assert_eq!(
            result,
            Some("com/example/lib/1.0-SNAPSHOT/lib\\\\path-1.0-%.jar".to_string()),
            "user-supplied `\\` must be escaped to preserve ESCAPE '\\' semantics"
        );
    }

    #[test]
    fn test_snapshot_like_pattern_escapes_wildcards_in_directory() {
        // Wildcards in any user-controlled segment (not just the filename)
        // must also be escaped. The version directory must still end with
        // `-SNAPSHOT` to trigger the helper.
        let result = snapshot_like_pattern("com/example/lib%/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar");
        assert_eq!(
            result,
            Some("com/example/lib\\%/1.0-SNAPSHOT/lib-1.0-%.jar".to_string()),
            "user-supplied wildcards in directory segments must also be escaped"
        );
    }

    // -----------------------------------------------------------------------
    // checksum_suffix
    // -----------------------------------------------------------------------

    #[test]
    fn test_checksum_suffix_md5() {
        assert_eq!(checksum_suffix(ChecksumType::Md5), "md5");
    }

    #[test]
    fn test_checksum_suffix_sha1() {
        assert_eq!(checksum_suffix(ChecksumType::Sha1), "sha1");
    }

    #[test]
    fn test_checksum_suffix_sha256() {
        assert_eq!(checksum_suffix(ChecksumType::Sha256), "sha256");
    }

    #[test]
    fn test_checksum_suffix_sha512() {
        assert_eq!(checksum_suffix(ChecksumType::Sha512), "sha512");
    }

    // -----------------------------------------------------------------------
    // checksum_suffix (used in virtual repo checksum resolution, #660)
    // -----------------------------------------------------------------------

    #[test]
    fn test_checksum_suffix_mapping() {
        assert_eq!(checksum_suffix(ChecksumType::Sha1), "sha1");
        assert_eq!(checksum_suffix(ChecksumType::Md5), "md5");
        assert_eq!(checksum_suffix(ChecksumType::Sha256), "sha256");
        assert_eq!(checksum_suffix(ChecksumType::Sha512), "sha512");
    }

    #[test]
    fn test_checksum_path_round_trip() {
        // Verify that parsing a checksum path and re-appending the suffix
        // yields the original path (important for virtual repo resolution).
        let paths = vec![
            "org/junit/junit/4.13.2/junit-4.13.2.jar.sha1",
            "com/example/lib/1.0/lib-1.0.pom.md5",
            "org/apache/maven/maven-core/3.9.6/maven-core-3.9.6.jar.sha256",
        ];
        for path in paths {
            let (base, ct) = parse_checksum_path(path).unwrap();
            let reconstructed = format!("{}.{}", base, checksum_suffix(ct));
            assert_eq!(reconstructed, path);
        }
    }

    // -----------------------------------------------------------------------
    // parse_snapshot_metadata_path (#839)
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_snapshot_metadata_path_basic() {
        let result =
            parse_snapshot_metadata_path("com/example/my-lib/1.0-SNAPSHOT/maven-metadata.xml");
        assert_eq!(
            result,
            Some((
                "com.example".to_string(),
                "my-lib".to_string(),
                "1.0-SNAPSHOT".to_string()
            ))
        );
    }

    #[test]
    fn test_parse_snapshot_metadata_path_deep_group() {
        let result =
            parse_snapshot_metadata_path("com/test/artifacthub/0.0.1-SNAPSHOT/maven-metadata.xml");
        assert_eq!(
            result,
            Some((
                "com.test".to_string(),
                "artifacthub".to_string(),
                "0.0.1-SNAPSHOT".to_string()
            ))
        );
    }

    #[test]
    fn test_parse_snapshot_metadata_path_leading_slash() {
        let result =
            parse_snapshot_metadata_path("/com/example/lib/2.0-SNAPSHOT/maven-metadata.xml");
        assert_eq!(
            result,
            Some((
                "com.example".to_string(),
                "lib".to_string(),
                "2.0-SNAPSHOT".to_string()
            ))
        );
    }

    #[test]
    fn test_parse_snapshot_metadata_path_release_returns_none() {
        let result = parse_snapshot_metadata_path("com/example/lib/1.0.0/maven-metadata.xml");
        assert_eq!(result, None);
    }

    #[test]
    fn test_parse_snapshot_metadata_path_artifact_level_returns_none() {
        // Artifact-level metadata is handled by parse_metadata_path instead.
        let result = parse_snapshot_metadata_path("com/example/lib/maven-metadata.xml");
        assert_eq!(result, None);
    }

    #[test]
    fn test_parse_snapshot_metadata_path_not_metadata_returns_none() {
        let result =
            parse_snapshot_metadata_path("com/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar");
        assert_eq!(result, None);
    }

    // -----------------------------------------------------------------------
    // extract_snapshot_info_from_filename (#839)
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_snapshot_info_primary_jar() {
        let info =
            extract_snapshot_info_from_filename("mylib-1.0-20260101.120000-3.jar", "mylib", "1.0")
                .unwrap();
        assert_eq!(info.timestamp, "20260101.120000");
        assert_eq!(info.build_number, 3);
        assert_eq!(info.classifier, None);
        assert_eq!(info.extension, "jar");
    }

    #[test]
    fn test_extract_snapshot_info_with_classifier() {
        let info = extract_snapshot_info_from_filename(
            "mylib-1.0-20260101.120000-3-sources.jar",
            "mylib",
            "1.0",
        )
        .unwrap();
        assert_eq!(info.classifier, Some("sources".to_string()));
        assert_eq!(info.extension, "jar");
        assert_eq!(info.build_number, 3);
    }

    #[test]
    fn test_extract_snapshot_info_pom() {
        let info = extract_snapshot_info_from_filename(
            "artifacthub-0.0.1-20260415.091234-7.pom",
            "artifacthub",
            "0.0.1",
        )
        .unwrap();
        assert_eq!(info.extension, "pom");
        assert_eq!(info.timestamp, "20260415.091234");
        assert_eq!(info.build_number, 7);
    }

    #[test]
    fn test_extract_snapshot_info_tar_gz() {
        let info = extract_snapshot_info_from_filename(
            "bundle-1.0-20260101.120000-1.tar.gz",
            "bundle",
            "1.0",
        )
        .unwrap();
        assert_eq!(info.extension, "tar.gz");
    }

    #[test]
    fn test_extract_snapshot_info_wrong_artifact_returns_none() {
        let result =
            extract_snapshot_info_from_filename("other-1.0-20260101.120000-3.jar", "mylib", "1.0");
        assert!(result.is_none());
    }

    #[test]
    fn test_extract_snapshot_info_non_timestamped_returns_none() {
        // Deployed under the SNAPSHOT alias (no timestamp) - not our pattern.
        let result = extract_snapshot_info_from_filename("mylib-1.0-SNAPSHOT.jar", "mylib", "1.0");
        assert!(result.is_none());
    }

    #[test]
    fn test_extract_snapshot_info_bad_timestamp_returns_none() {
        // Garbage where the timestamp should be.
        let result =
            extract_snapshot_info_from_filename("mylib-1.0-notatimestamp-3.jar", "mylib", "1.0");
        assert!(result.is_none());
    }

    // -----------------------------------------------------------------------
    // snapshot_version_value
    // -----------------------------------------------------------------------

    #[test]
    fn test_snapshot_version_value_basic() {
        let entry = SnapshotEntry {
            classifier: None,
            extension: "jar".into(),
            timestamp: "20260101.120000".into(),
            build_number: 3,
        };
        assert_eq!(
            snapshot_version_value("1.0", &entry),
            "1.0-20260101.120000-3"
        );
    }

    // -----------------------------------------------------------------------
    // generate_snapshot_metadata_xml (#839)
    // -----------------------------------------------------------------------

    #[test]
    fn test_generate_snapshot_metadata_xml_single_entry() {
        let entries = vec![SnapshotEntry {
            classifier: None,
            extension: "jar".into(),
            timestamp: "20260101.120000".into(),
            build_number: 1,
        }];
        let xml = generate_snapshot_metadata_xml("com.example", "mylib", "1.0-SNAPSHOT", &entries)
            .unwrap();
        assert!(xml.contains("<groupId>com.example</groupId>"));
        assert!(xml.contains("<artifactId>mylib</artifactId>"));
        assert!(xml.contains("<version>1.0-SNAPSHOT</version>"));
        assert!(xml.contains("<timestamp>20260101.120000</timestamp>"));
        assert!(xml.contains("<buildNumber>1</buildNumber>"));
        assert!(xml.contains("<value>1.0-20260101.120000-1</value>"));
        assert!(xml.contains("<extension>jar</extension>"));
        assert!(xml.contains("<lastUpdated>20260101120000</lastUpdated>"));
    }

    #[test]
    fn test_generate_snapshot_metadata_xml_empty_returns_none() {
        let xml = generate_snapshot_metadata_xml("com.example", "lib", "1.0-SNAPSHOT", &[]);
        assert!(xml.is_none());
    }

    #[test]
    fn test_generate_snapshot_metadata_xml_non_snapshot_returns_none() {
        let entries = vec![SnapshotEntry {
            classifier: None,
            extension: "jar".into(),
            timestamp: "20260101.120000".into(),
            build_number: 1,
        }];
        // version must end with -SNAPSHOT
        let xml = generate_snapshot_metadata_xml("com.example", "lib", "1.0", &entries);
        assert!(xml.is_none());
    }

    #[test]
    fn test_generate_snapshot_metadata_xml_picks_latest_timestamp() {
        let entries = vec![
            SnapshotEntry {
                classifier: None,
                extension: "jar".into(),
                timestamp: "20260101.120000".into(),
                build_number: 1,
            },
            SnapshotEntry {
                classifier: None,
                extension: "jar".into(),
                timestamp: "20260201.120000".into(),
                build_number: 2,
            },
        ];
        let xml = generate_snapshot_metadata_xml("com.example", "mylib", "1.0-SNAPSHOT", &entries)
            .unwrap();
        // Top-level snapshot should reflect the later one (20260201 > 20260101).
        assert!(xml.contains("<timestamp>20260201.120000</timestamp>"));
        assert!(xml.contains("<buildNumber>2</buildNumber>"));
    }

    #[test]
    fn test_generate_snapshot_metadata_xml_with_classifier() {
        let entries = vec![
            SnapshotEntry {
                classifier: None,
                extension: "jar".into(),
                timestamp: "20260101.120000".into(),
                build_number: 1,
            },
            SnapshotEntry {
                classifier: Some("sources".into()),
                extension: "jar".into(),
                timestamp: "20260101.120000".into(),
                build_number: 1,
            },
        ];
        let xml = generate_snapshot_metadata_xml("com.example", "mylib", "1.0-SNAPSHOT", &entries)
            .unwrap();
        assert!(xml.contains("<classifier>sources</classifier>"));
        // Both entries should appear in snapshotVersions.
        let occurrences = xml.matches("<snapshotVersion>").count();
        assert_eq!(occurrences, 2);
    }

    #[test]
    fn test_generate_snapshot_metadata_xml_dedupes_by_key() {
        // Two entries for the same (classifier=None, extension=jar) key; the
        // later timestamp should win and only one snapshotVersion entry emitted.
        let entries = vec![
            SnapshotEntry {
                classifier: None,
                extension: "jar".into(),
                timestamp: "20260101.120000".into(),
                build_number: 1,
            },
            SnapshotEntry {
                classifier: None,
                extension: "jar".into(),
                timestamp: "20260201.120000".into(),
                build_number: 2,
            },
        ];
        let xml = generate_snapshot_metadata_xml("com.example", "mylib", "1.0-SNAPSHOT", &entries)
            .unwrap();
        let occurrences = xml.matches("<snapshotVersion>").count();
        assert_eq!(occurrences, 1);
        assert!(xml.contains("<value>1.0-20260201.120000-2</value>"));
    }

    // -----------------------------------------------------------------------
    // parse_snapshot_versions_xml (#839)
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_snapshot_versions_xml_roundtrip() {
        // Generate XML from a known set of entries, then parse it back. The
        // parsed entries must contain every (classifier, extension, timestamp,
        // buildNumber) from the input.
        let entries = vec![
            SnapshotEntry {
                classifier: None,
                extension: "jar".into(),
                timestamp: "20260101.120000".into(),
                build_number: 1,
            },
            SnapshotEntry {
                classifier: Some("sources".into()),
                extension: "jar".into(),
                timestamp: "20260101.120000".into(),
                build_number: 1,
            },
        ];
        let xml = generate_snapshot_metadata_xml("com.example", "mylib", "1.0-SNAPSHOT", &entries)
            .unwrap();
        let parsed = parse_snapshot_versions_xml(&xml);
        assert_eq!(parsed.len(), 2);
        assert!(parsed.iter().any(|e| e.classifier.is_none()
            && e.extension == "jar"
            && e.build_number == 1
            && e.timestamp == "20260101.120000"));
        assert!(parsed
            .iter()
            .any(|e| e.classifier.as_deref() == Some("sources")
                && e.extension == "jar"
                && e.build_number == 1
                && e.timestamp == "20260101.120000"));
    }

    #[test]
    fn test_parse_snapshot_versions_xml_no_snapshot_block() {
        // Metadata without a <snapshotVersions> block yields an empty list.
        let xml = r#"<metadata><groupId>g</groupId><artifactId>a</artifactId></metadata>"#;
        let parsed = parse_snapshot_versions_xml(xml);
        assert!(parsed.is_empty());
    }

    #[tokio::test]
    async fn test_hosted_snapshot_metadata_generated_from_replicated_timestamped_rows() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };

        let router = fx.router_with_auth(super::router());
        let base = "org/example/ak/maven/ak-snapshot/1.0-SNAPSHOT";
        let timestamped = "1.0-20260702.120000-1";
        let uploads = [
            (
                format!("{base}/ak-snapshot-{timestamped}.jar"),
                bytes::Bytes::from_static(b"snapshot jar bytes"),
            ),
            (
                format!("{base}/ak-snapshot-{timestamped}.pom"),
                bytes::Bytes::from_static(
                    br#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example.ak.maven</groupId>
  <artifactId>ak-snapshot</artifactId>
  <version>1.0-SNAPSHOT</version>
</project>"#,
                ),
            ),
        ];

        for (path, body) in uploads {
            let (status, response_body) = tdh::send(
                router.clone(),
                tdh::put(format!("/{}/{}", fx.repo_key, path), body),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CREATED,
                "Maven PUT must create {path}; body={}",
                String::from_utf8_lossy(&response_body)
            );
        }

        let metadata_path = format!("/{}/{}/maven-metadata.xml", fx.repo_key, base);
        let (status, body) = tdh::send(router, tdh::get(metadata_path.clone())).await;

        fx.teardown().await;

        assert_eq!(
            status,
            StatusCode::OK,
            "hosted target peer must synthesize SNAPSHOT metadata from replicated timestamped rows; body={}",
            String::from_utf8_lossy(&body)
        );
        let xml = String::from_utf8(body.to_vec()).expect("metadata is utf-8");
        assert!(xml.contains("<groupId>org.example.ak.maven</groupId>"));
        assert!(xml.contains("<artifactId>ak-snapshot</artifactId>"));
        assert!(xml.contains("<version>1.0-SNAPSHOT</version>"));
        assert!(xml.contains("<extension>jar</extension>"));
        assert!(xml.contains("<extension>pom</extension>"));
        assert!(xml.contains("<value>1.0-20260702.120000-1</value>"));
    }

    /// #5573: a Maven publish's `artifact.uploaded` event names the row the
    /// PUT wrote, as the handler holds it. It used to re-select the newest
    /// live row with the same `(repository_id, checksum_sha256)`: a query no
    /// index serves (the top database cost of a busy hosted Maven repository)
    /// that names another file when the repository already holds the same
    /// bytes at a different path with a later `created_at`.
    #[tokio::test]
    async fn publish_event_names_the_written_row_not_a_checksum_twin_5573() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let body = bytes::Bytes::from_static(b"ak-5573 shared jar bytes");
        let checksum = format!("{:x}", Sha256::digest(&body));
        // The same bytes, already live at another coordinate and ordered
        // after the row the PUT is about to write.
        let twin: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key, created_at) \
             VALUES ($1, 'org/example/ak5573/twin/1.0/twin-1.0.jar', 'twin', '1.0', $2, $3, \
                     'application/java-archive', 'ak5573-twin', NOW() + INTERVAL '1 hour') \
             RETURNING id",
        )
        .bind(fx.repo_id)
        .bind(body.len() as i64)
        .bind(&checksum)
        .fetch_one(&fx.pool)
        .await
        .expect("seed the checksum twin");

        let path = "org/example/ak5573/lib/1.0/lib-1.0.jar";
        let mut events = fx.state.event_bus.subscribe();
        let (status, response) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::put(format!("/{}/{path}", fx.repo_key), body),
        )
        .await;
        let written = tdh::artifact_id_at(&fx.pool, fx.repo_id, path).await;
        let uploaded: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
            .filter(|e| e.event_type == "artifact.uploaded")
            .collect();
        fx.teardown().await;

        assert_eq!(
            status,
            StatusCode::CREATED,
            "Maven PUT must create {path}; body={}",
            String::from_utf8_lossy(&response)
        );
        assert_ne!(written, twin);
        assert_eq!(uploaded.len(), 1, "exactly one event: {uploaded:?}");
        assert_eq!(
            uploaded[0].entity_id,
            written.to_string(),
            "the event must name the row the PUT wrote, not the checksum twin {twin}"
        );
        assert_eq!(uploaded[0].repository_id, Some(fx.repo_id));
        assert_eq!(uploaded[0].actor, Some(fx.user_id.to_string()));
    }

    /// #4889 decision: a client-deployed `maven-metadata.xml` stays row-less
    /// and is never queued to push peers. Only the versioned files travel; the
    /// peer regenerates its metadata from those rows (see the snapshot test
    /// above). This pins the decision so a later change that gives the
    /// document a row, and so a push, is a deliberate one.
    #[tokio::test]
    async fn client_maven_metadata_xml_is_not_pushed_4889() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&fx.pool, fx.repo_id, "maven-4889").await;
        let router = fx.router_with_auth(super::router());
        let jar = "org/example/ak/push/lib/1.0/lib-1.0.jar";
        let metadata = "org/example/ak/push/lib/maven-metadata.xml";
        let uploads = [
            (jar, bytes::Bytes::from_static(b"release jar bytes")),
            (
                metadata,
                bytes::Bytes::from_static(
                    br#"<metadata><groupId>org.example.ak.push</groupId><artifactId>lib</artifactId><versioning><release>1.0</release><versions><version>1.0</version></versions></versioning></metadata>"#,
                ),
            ),
        ];
        let mut statuses = Vec::new();
        for (path, body) in uploads {
            let (status, _) = tdh::send(
                router.clone(),
                tdh::put(format!("/{}/{}", fx.repo_key, path), body),
            )
            .await;
            statuses.push(status);
        }

        let queued = tdh::queued_push_paths_settled(&fx.pool, peer_id, fx.repo_id, jar).await;
        let metadata_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(fx.repo_id)
        .bind(metadata)
        .fetch_one(&fx.pool)
        .await
        .expect("count metadata rows");
        tdh::delete_push_peer(&fx.pool, peer_id).await;
        fx.teardown().await;

        assert!(
            statuses.iter().all(|s| *s == StatusCode::CREATED),
            "both deploys must succeed: {statuses:?}"
        );
        assert_eq!(metadata_rows, 0, "maven-metadata.xml must stay row-less");
        assert_eq!(
            queued,
            vec![jar.to_string()],
            "only the versioned file is pushed; peers regenerate maven-metadata.xml"
        );
    }

    /// #4916: a group-level plugin-prefix `maven-metadata.xml` is the only
    /// copy of the prefix -> artifactId mapping and cannot be regenerated by
    /// a peer. Unlike an artifact-level version index it gets a row and is
    /// pushed to peers, while still being served at its original path.
    #[tokio::test]
    async fn plugin_prefix_metadata_is_pushed_4916() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&fx.pool, fx.repo_id, "maven-4916").await;
        let router = fx.router_with_auth(super::router());
        let plugin_path = "org/example/plugins/maven-metadata.xml";
        let plugin_xml = br#"<metadata>
  <plugins>
    <plugin>
      <name>Example Plugin</name>
      <prefix>example</prefix>
      <artifactId>example-maven-plugin</artifactId>
    </plugin>
  </plugins>
</metadata>"#;
        let (status, upload_body) = tdh::send(
            router.clone(),
            tdh::put(
                format!("/{}/{}", fx.repo_key, plugin_path),
                bytes::Bytes::from_static(plugin_xml),
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "plugin-prefix metadata upload failed: {}",
            String::from_utf8_lossy(&upload_body)
        );

        let queued =
            tdh::queued_push_paths_settled(&fx.pool, peer_id, fx.repo_id, plugin_path).await;
        let row: Option<(String, serde_json::Value)> = sqlx::query_as(
            "SELECT a.path, am.metadata FROM artifacts a \
             JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 AND a.path = $2",
        )
        .bind(fx.repo_id)
        .bind(plugin_path)
        .fetch_optional(&fx.pool)
        .await
        .expect("load plugin metadata row");
        let package_rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM packages WHERE repository_id = $1")
                .bind(fx.repo_id)
                .fetch_one(&fx.pool)
                .await
                .expect("count packages");
        let (get_status, get_body) = tdh::send(
            router,
            tdh::get(format!("/{}/{}", fx.repo_key, plugin_path)),
        )
        .await;
        tdh::delete_push_peer(&fx.pool, peer_id).await;
        fx.teardown().await;

        let (row_path, metadata) = row.expect("plugin-prefix metadata must have an artifact row");
        assert_eq!(row_path, plugin_path);
        assert_eq!(metadata["pluginPrefixMetadata"], true);
        assert_eq!(
            queued,
            vec![plugin_path.to_string()],
            "the plugin mapping must be queued for the push peer"
        );
        assert_eq!(
            package_rows, 0,
            "a plugin-prefix mapping is not a package version"
        );
        assert_eq!(get_status, StatusCode::OK);
        assert!(
            String::from_utf8_lossy(&get_body).contains("<prefix>example</prefix>"),
            "the stored mapping must still be served at its original path"
        );
    }

    /// #5693: plugin-prefix detection must not reclassify an artifact-level
    /// or version-level `maven-metadata.xml` whose body happens to contain a
    /// `<plugins>` block. Both stay row-less version indexes (the #4889
    /// decision), are not queued to push peers, and are still served at
    /// their path. The group-level control is
    /// `plugin_prefix_metadata_is_pushed_4916`.
    #[tokio::test]
    async fn artifact_level_metadata_with_plugins_stays_row_less_5693() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&fx.pool, fx.repo_id, "maven-5693").await;
        let router = fx.router_with_auth(super::router());
        let jar = "com/x/lib/1.0/lib-1.0.jar";
        let artifact_level = "com/x/lib/maven-metadata.xml";
        let version_level = "com/x/lib/1.0-SNAPSHOT/maven-metadata.xml";
        let artifact_level_xml: &[u8] = br#"<metadata>
  <groupId>com.x</groupId>
  <artifactId>lib</artifactId>
  <versioning><release>1.0</release><versions><version>1.0</version></versions></versioning>
  <plugins><plugin><prefix>marker</prefix><artifactId>marker-maven-plugin</artifactId></plugin></plugins>
</metadata>"#;
        // No `<versioning>`: only the path rules this one out.
        let version_level_xml: &[u8] = br#"<metadata>
  <plugins><plugin><prefix>marker</prefix><artifactId>marker-maven-plugin</artifactId></plugin></plugins>
</metadata>"#;
        let mut statuses = Vec::new();
        for (path, body) in [
            (artifact_level, artifact_level_xml),
            (version_level, version_level_xml),
            (jar, b"release jar bytes".as_slice()),
        ] {
            let (status, _) = tdh::send(
                router.clone(),
                tdh::put(
                    format!("/{}/{}", fx.repo_key, path),
                    bytes::Bytes::copy_from_slice(body),
                ),
            )
            .await;
            statuses.push(status);
        }

        let queued = tdh::queued_push_paths_settled(&fx.pool, peer_id, fx.repo_id, jar).await;
        let metadata_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 \
             AND path LIKE '%maven-metadata.xml'",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("count metadata rows");
        let (get_status, get_body) = tdh::send(
            router,
            tdh::get(format!("/{}/{}", fx.repo_key, version_level)),
        )
        .await;
        tdh::delete_push_peer(&fx.pool, peer_id).await;
        fx.teardown().await;

        assert!(
            statuses.iter().all(|s| *s == StatusCode::CREATED),
            "every deploy must succeed: {statuses:?}"
        );
        assert_eq!(
            metadata_rows, 0,
            "artifact- and version-level maven-metadata.xml must stay row-less"
        );
        assert_eq!(
            queued,
            vec![jar.to_string()],
            "only the versioned file is pushed; neither metadata file is"
        );
        assert_eq!(get_status, StatusCode::OK);
        assert!(
            String::from_utf8_lossy(&get_body).contains("<prefix>marker</prefix>"),
            "the stored version-level document is still served at its path"
        );
    }

    /// #4916: a replicated plugin-prefix mapping is merged into the one the
    /// peer already holds, not written over it. A peer-only prefix survives,
    /// the incoming entry wins a prefix collision, and an incoming document
    /// that already covers every stored prefix is stored byte for byte. The
    /// replicated write is not queued back to the source.
    #[tokio::test]
    async fn replicated_plugin_prefix_metadata_is_merged_not_overwritten_4916() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&fx.pool, fx.repo_id, "maven-4916-merge").await;
        let router = fx.router_with_auth(super::router());
        let plugin_path = "org/example/plugins/maven-metadata.xml";
        let uri = format!("/{}/{}", fx.repo_key, plugin_path);
        let doc = |entries: &[(&str, &str)]| {
            let mut xml = String::from("<metadata>\n  <plugins>\n");
            for (prefix, artifact_id) in entries {
                xml.push_str(&format!(
                    "    <plugin>\n      <prefix>{prefix}</prefix>\n      \
                     <artifactId>{artifact_id}</artifactId>\n    </plugin>\n"
                ));
            }
            xml.push_str("  </plugins>\n</metadata>\n");
            bytes::Bytes::from(xml)
        };
        let replicated_put = |body: bytes::Bytes| {
            let mut req = tdh::put(uri.clone(), body);
            req.headers_mut().insert(
                "x-artifact-keeper-replication",
                axum::http::HeaderValue::from_static("true"),
            );
            req
        };

        // The peer's own mapping, deployed by a client here.
        let (status, _) = tdh::send(
            router.clone(),
            tdh::put(
                uri.clone(),
                doc(&[
                    ("local", "local-maven-plugin"),
                    ("shared", "old-maven-plugin"),
                ]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let queued_before =
            tdh::queued_push_paths_settled(&fx.pool, peer_id, fx.repo_id, plugin_path).await;
        // Settle the client deploy's push, so a replicated write that queued
        // (or re-armed) a push back to the source would show as pending.
        sqlx::query("UPDATE sync_tasks SET status = 'completed' WHERE peer_instance_id = $1")
            .bind(peer_id)
            .execute(&fx.pool)
            .await
            .expect("settle the client deploy's push");

        // A replicated mapping that lacks the peer-only prefix.
        let (status, _) = tdh::send(
            router.clone(),
            replicated_put(doc(&[
                ("shared", "new-maven-plugin"),
                ("remote", "remote-maven-plugin"),
            ])),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let (_, merged) = tdh::send(router.clone(), tdh::get(uri.clone())).await;
        let merged_entries =
            crate::formats::maven::parse_plugin_prefix_entries(&String::from_utf8_lossy(&merged));
        let queued_after_merge: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sync_tasks WHERE peer_instance_id = $1 \
             AND status = 'pending'",
        )
        .bind(peer_id)
        .fetch_one(&fx.pool)
        .await
        .expect("count pending push tasks");
        let (row_size, row_sha): (i64, String) = sqlx::query_as(
            "SELECT size_bytes, checksum_sha256 FROM artifacts \
             WHERE repository_id = $1 AND path = $2",
        )
        .bind(fx.repo_id)
        .bind(plugin_path)
        .fetch_one(&fx.pool)
        .await
        .expect("plugin metadata row");

        // A replicated mapping that covers every stored prefix is kept as sent.
        let superset = doc(&[
            ("shared", "new-maven-plugin"),
            ("remote", "remote-maven-plugin"),
            ("local", "local-maven-plugin"),
            ("extra", "extra-maven-plugin"),
        ]);
        let (status, _) = tdh::send(router.clone(), replicated_put(superset.clone())).await;
        assert_eq!(status, StatusCode::CREATED);
        let (_, stored) = tdh::send(router, tdh::get(uri.clone())).await;
        tdh::delete_push_peer(&fx.pool, peer_id).await;
        fx.teardown().await;

        let prefixes: Vec<(&str, &str)> = merged_entries
            .iter()
            .map(|e| (e.prefix.as_str(), e.artifact_id.as_str()))
            .collect();
        assert!(
            prefixes.contains(&("local", "local-maven-plugin")),
            "{prefixes:?}"
        );
        assert!(
            prefixes.contains(&("remote", "remote-maven-plugin")),
            "{prefixes:?}"
        );
        assert!(
            prefixes.contains(&("shared", "new-maven-plugin")),
            "the incoming entry wins a prefix collision: {prefixes:?}"
        );
        assert_eq!(prefixes.len(), 3, "{prefixes:?}");
        assert_eq!(
            row_size,
            merged.len() as i64,
            "the row describes the merged bytes"
        );
        assert_eq!(row_sha.trim(), format!("{:x}", Sha256::digest(&merged)));
        assert_eq!(queued_before, vec![plugin_path.to_string()]);
        assert_eq!(
            queued_after_merge, 0,
            "a replicated write must not queue a push back to the source"
        );
        assert_eq!(
            stored, superset,
            "a covering document is stored byte for byte"
        );
    }

    // ── DB-backed HTTP-level regression tests (no_op without DATABASE_URL) ──
    //
    // These exercise the maven `download` handler end-to-end through the
    // actual axum Router so a future refactor that breaks virtual-repo
    // routing surfaces the failure here, not at release-gate time.

    /// #3839 / #4476: the PUT path takes its Maven mutability from
    /// `cache_classifier::maven_coordinate_is_republishable`, not from a
    /// hand-rolled `version.contains("SNAPSHOT")`.
    ///
    /// * a RESOLVED unique snapshot (`…-20260827.132833-10.jar`) is
    ///   republished in place (#4476): a snapshot repository is mutable, a
    ///   build may deploy the same timestamped file twice, and the Maven guide
    ///   documents that snapshots can be overwritten. `classify` still calls
    ///   it `Immutable` for the proxy cache, which is a separate question.
    /// * a NON-unique snapshot (`…-1.0-SNAPSHOT.jar`) is republished in place
    ///   by design — that is #3295, and it must keep working.
    /// * `1.0-SNAPSHOT-rc1` merely CONTAINS the token; the classifier's
    ///   component-wise `ends_with("-snapshot")` reads it as a release, and the
    ///   handler must agree instead of treating it as a snapshot (#3839).
    ///
    /// Each case asserts the handler's answer AND `classify`'s answer, so
    /// neither can drift without failing here.
    #[tokio::test]
    async fn test_maven_put_takes_snapshot_mutability_from_classifier_3839() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::repository::RepositoryFormat;
        use crate::services::cache_classifier;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };

        let first = bytes::Bytes::from_static(b"first bytes -- the pinned deployment");
        let second = bytes::Bytes::from_static(b"SECOND bytes, different length + content");

        // (path, may the second upload replace the first?, does the proxy
        // cache classify it immutable?)
        let cases: [(&str, bool, bool); 3] = [
            (
                "com/example/probe/6.0-SNAPSHOT/probe-6.0-20260827.132833-10.jar",
                true,
                true,
            ),
            (
                "com/example/probe/1.0-SNAPSHOT/probe-1.0-SNAPSHOT.jar",
                true,
                false,
            ),
            (
                "com/example/probe/1.0-SNAPSHOT-rc1/probe-1.0-SNAPSHOT-rc1.jar",
                false,
                true,
            ),
        ];

        let mut observed = Vec::new();
        for (path, _, _) in cases {
            let app = fx.router_with_auth(super::router());
            let (s1, _) = tdh::send(
                app,
                tdh::put(format!("/{}/{}", fx.repo_key, path), first.clone()),
            )
            .await;
            let app = fx.router_with_auth(super::router());
            let (s2, b2) = tdh::send(
                app,
                tdh::put(format!("/{}/{}", fx.repo_key, path), second.clone()),
            )
            .await;
            let app = fx.router_with_auth(super::router());
            let (sg, stored) = tdh::send(app, tdh::get(format!("/{}/{}", fx.repo_key, path))).await;
            observed.push((path, s1, s2, b2, sg, stored));
        }

        fx.teardown().await;

        for ((path, republishable, cached_immutable), (p, s1, s2, b2, sg, stored)) in
            cases.iter().zip(observed)
        {
            assert_eq!(path, &p);
            assert_eq!(
                s1,
                StatusCode::CREATED,
                "{path}: the first upload must be accepted"
            );
            assert_eq!(sg, StatusCode::OK, "{path}: stored artifact must download");

            // The classifier's own verdicts, asserted alongside the handler's.
            let immutable =
                cache_classifier::classify(&RepositoryFormat::Maven, path).is_immutable();
            assert_eq!(
                immutable, *cached_immutable,
                "{path}: test expectation must match `classify_maven`"
            );
            assert_eq!(
                cache_classifier::maven_coordinate_is_republishable(path),
                *republishable,
                "{path}: test expectation must match the PUT-path predicate"
            );

            if *republishable {
                assert_eq!(
                    s2,
                    StatusCode::CREATED,
                    "{path}: a SNAPSHOT coordinate is republished in place \
                     (#3295, #4476); body={}",
                    String::from_utf8_lossy(&b2)
                );
                assert_eq!(
                    &stored[..],
                    &second[..],
                    "{path}: the republished bytes must be the stored bytes"
                );
            } else {
                assert_eq!(
                    s2,
                    StatusCode::CONFLICT,
                    "{path}: a release coordinate must refuse the overwrite \
                     instead of silently accepting it; body={}",
                    String::from_utf8_lossy(&b2)
                );
                assert_eq!(
                    &stored[..],
                    &first[..],
                    "{path}: a refused overwrite must leave the stored bytes alone"
                );
            }
        }
    }

    /// #4308: a database failure while authorizing a Maven virtual's members
    /// must answer a retryable server error (503 for a pool timeout), never
    /// the definitive 404 "Virtual
    /// repository has no accessible members" that Gradle records as a missing
    /// artifact and stops asking for. The checksum route still went through
    /// the flattening `authorize_virtual_members`, which turned the error into
    /// an empty member set; the artifact route is the control (it already
    /// used the fallible form). A real denial still answers the 404, checked
    /// after the outage ends.
    #[tokio::test]
    async fn test_maven_virtual_authz_db_failure_is_503_not_404_4308() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("virtual", "maven").await else {
            return;
        };
        let (member_id, member_key, member_dir) =
            tdh::create_repo(&fx.pool, "local", "maven").await;
        tdh::grant_repo_access(&fx.pool, member_id, fx.user_id).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_id, 1).await;
        let path = "com/example/k/1.0/k-1.0.jar";
        let member_info = tdh::make_repo_info(member_id, &member_key, &member_dir, "local", None);
        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &member_info,
            &format!("maven/{path}"),
            path,
            "k",
            "1.0",
            "application/java-archive",
            bytes::Bytes::from_static(b"k jar"),
            fx.user_id,
        )
        .await;

        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let outage = tdh::AuthzQueryOutage::start(&fx.pool)
            .await
            .expect("database configured");
        let state = tdh::build_state(outage.pool.clone(), fx.storage_dir.to_str().unwrap());
        let mut during = Vec::new();
        for leaf in [path.to_string(), format!("{path}.sha1")] {
            let app = tdh::router_with_auth(super::router(), state.clone(), auth.clone());
            let (status, body) =
                tdh::send(app, tdh::get(format!("/{}/{}", fx.repo_key, leaf))).await;
            during.push((leaf, status, String::from_utf8_lossy(&body).into_owned()));
        }
        outage.end().await;

        // Control: with the database healthy, a caller holding no grant on
        // the member still gets the shared 404 (#3452 is unchanged).
        let (stranger_id, stranger_name) = tdh::create_user(&fx.pool).await;
        let app = tdh::router_with_auth(
            super::router(),
            fx.state.clone(),
            tdh::make_auth(stranger_id, &stranger_name),
        );
        let (denied, _) = tdh::send(app, tdh::get(format!("/{}/{}.sha1", fx.repo_key, path))).await;

        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_user(&fx.pool, stranger_id).await;
        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        // The injected failure is a lock timeout, which `map_db_err` answers
        // 500; a pool timeout (the reported trigger) goes through the same
        // `Err` and answers 503 + POOL_EXHAUSTED. Either is retryable; the
        // bug was the definitive 404.
        for (leaf, status, body) in during {
            assert!(
                status.is_server_error(),
                "{leaf}: an authorization query failure must be a retryable \
                 server error, not a cacheable miss; got {status}, body={body}"
            );
        }
        assert_eq!(denied, StatusCode::NOT_FOUND);
    }

    /// #4476: a Maven build that deploys the same attached snapshot artifact
    /// twice in one execution PUTs the same timestamped path twice. Up to
    /// 1.8.0 both were accepted, as the Maven guide documents ("snapshots ...
    /// can be overwritten"); #3839 made a resolved unique snapshot immutable
    /// and the second PUT answered 409, failing `mvn deploy`. Both the
    /// identical-bytes redeploy and a rebuilt (different-bytes) one must be
    /// accepted, and the stored bytes must be the latest upload.
    #[tokio::test]
    async fn test_maven_redeploy_of_a_unique_snapshot_artifact_is_accepted_4476() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let path = "com/example/object/1.0-SNAPSHOT/object-1.0-20261006.124037-3-clear.jar";
        let uri = format!("/{}/{}", fx.repo_key, path);
        let first = bytes::Bytes::from_static(b"object-clear.jar first build");
        let rebuilt = bytes::Bytes::from_static(b"object-clear.jar rebuilt, other bytes");

        let mut statuses = Vec::new();
        for body in [first.clone(), first.clone(), rebuilt.clone()] {
            let app = fx.router_with_auth(super::router());
            let (status, resp) = tdh::send(app, tdh::put(uri.clone(), body)).await;
            statuses.push((status, String::from_utf8_lossy(&resp).into_owned()));
        }
        let app = fx.router_with_auth(super::router());
        let (sg, stored) = tdh::send(app, tdh::get(uri.clone())).await;
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2 \
             AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .bind(path)
        .fetch_one(&fx.pool)
        .await
        .expect("count artifact rows");
        fx.teardown().await;

        for (i, (status, body)) in statuses.iter().enumerate() {
            assert_eq!(
                *status,
                StatusCode::CREATED,
                "upload {i} of the same snapshot artifact must be accepted; body={body}"
            );
        }
        assert_eq!(sg, StatusCode::OK);
        assert_eq!(&stored[..], &rebuilt[..], "the latest deploy is served");
        assert_eq!(rows, 1, "a redeploy rewrites the one row in place");
    }

    /// GHSA-7jgx-44vm-93pr: a rebuilt snapshot deployed over a held one
    /// starts its own upload hold instead of inheriting the old bytes'
    /// nearly spent window, and an identical redeploy keeps the window.
    #[tokio::test]
    async fn test_maven_redeploy_of_new_bytes_starts_a_fresh_hold() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        tdh::enable_proxy_quarantine(&fx.pool, fx.repo_id, 60).await;
        let path = "com/example/held/1.0-SNAPSHOT/held-1.0-20261217.101500-1-clear.jar";
        let uri = format!("/{}/{}", fx.repo_key, path);
        let deploy = |body: &'static [u8]| {
            let app = fx.router_with_auth(super::router());
            tdh::send(app, tdh::put(uri.clone(), bytes::Bytes::from_static(body)))
        };

        let (first, _) = deploy(b"held.jar first build").await;
        let (id, _, _) = tdh::live_hold_at(&fx.pool, fx.repo_id, path)
            .await
            .expect("first deploy stored");
        // The first build's hold is nearly spent.
        sqlx::query(
            "UPDATE artifacts SET quarantine_until = NOW() + INTERVAL '59 seconds' WHERE id = $1",
        )
        .bind(id)
        .execute(&fx.pool)
        .await
        .expect("age the first hold");
        let (identical, _) = deploy(b"held.jar first build").await;
        let after_identical = tdh::live_hold_at(&fx.pool, fx.repo_id, path).await;
        let (rebuilt, _) = deploy(b"held.jar rebuilt, other bytes").await;
        let after_rebuild = tdh::live_hold_at(&fx.pool, fx.repo_id, path).await;
        // Through the Maven download route: refused while held, served once
        // the new bytes' own window has passed (rv-7jgx-c 2).
        let fetch = || {
            let app = fx.router_with_auth(super::router());
            tdh::send(app, tdh::get(uri.clone()))
        };
        let (held_get, _) = fetch().await;
        sqlx::query(
            "UPDATE artifacts SET quarantine_until = NOW() - INTERVAL '1 minute' WHERE id = $1",
        )
        .bind(id)
        .execute(&fx.pool)
        .await
        .expect("let the rebuild's hold lapse");
        let (lapsed_get, lapsed_body) = fetch().await;
        fx.teardown().await;

        assert_eq!(held_get, StatusCode::CONFLICT, "the rebuild is held");
        assert_eq!(lapsed_get, StatusCode::OK, "served once its window passed");
        assert_eq!(&lapsed_body[..], b"held.jar rebuilt, other bytes");

        assert_eq!(
            (first, identical, rebuilt),
            (
                StatusCode::CREATED,
                StatusCode::CREATED,
                StatusCode::CREATED
            )
        );
        let (_, status, until) = after_identical.expect("row after the identical redeploy");
        assert_eq!(status.as_deref(), Some("quarantined"));
        assert!(
            !tdh::is_fresh_hour_hold(until),
            "identical bytes keep their window, got {until:?}"
        );
        let (rebuilt_id, status, until) = after_rebuild.expect("row after the rebuild");
        assert_eq!(rebuilt_id, id, "a redeploy rewrites the one row in place");
        assert_eq!(status.as_deref(), Some("quarantined"));
        assert!(
            tdh::is_fresh_hour_hold(until),
            "new bytes must start a fresh hold, got {until:?}"
        );
    }

    /// #3587: concurrent Maven uploads of the SAME path must not surface
    /// `duplicate key value violates unique constraint
    /// "artifacts_repository_id_path_key"` as a 500.
    ///
    /// The handler checked for an existing row and then INSERTed, so under
    /// upload pressure two requests could both see no row and both insert; the
    /// loser's constraint violation became a 500 for a perfectly ordinary
    /// SNAPSHOT republish. The insert is now an upsert, so every racer gets a
    /// 201 and exactly one row survives.
    ///
    /// The path is the shape from the issue's own log line — a `-SNAPSHOT`
    /// version directory with a classifier-mutable leaf, i.e. a coordinate
    /// that is legitimately republishable (#3839).
    ///
    /// Multi-thread runtime on purpose: on the current-thread runtime the
    /// racers interleave only at their own await points, and the plain-INSERT
    /// bug this pins was detected in roughly one run in five. Eight worker
    /// threads make the statements genuinely overlap (#3814).
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_concurrent_maven_uploads_of_one_path_do_not_500_3587() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };

        let path = "com/example/race/my-item/1.0.0-SNAPSHOT/my-item-1.0.0-SNAPSHOT.jar";
        const RACERS: usize = 8;

        let mut handles = Vec::with_capacity(RACERS);
        for i in 0..RACERS {
            let app = fx.router_with_auth(super::router());
            let uri = format!("/{}/{}", fx.repo_key, path);
            let body = bytes::Bytes::from(format!("racer {i} payload bytes"));
            handles.push(tokio::spawn(async move {
                tdh::send(app, tdh::put(uri, body)).await
            }));
        }

        let mut results = Vec::with_capacity(RACERS);
        for h in handles {
            results.push(h.await.expect("upload task must not panic"));
        }

        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(fx.repo_id)
        .bind(path)
        .fetch_one(&fx.pool)
        .await
        .expect("count artifact rows");

        fx.teardown().await;

        for (status, body) in &results {
            assert_eq!(
                *status,
                StatusCode::CREATED,
                "every concurrent upload of a republishable coordinate must \
                 succeed; a UNIQUE-constraint 500 is the #3587 bug. body={}",
                String::from_utf8_lossy(body)
            );
        }
        assert_eq!(
            rows, 1,
            "the upsert must leave exactly one row for the contended path"
        );
    }

    /// #4633: a Maven version's catalog size is the total of its files. The
    /// smallest-`(checksum, size)` guard kept one file's size as the version's,
    /// so the Packages page showed the pom's few bytes (or whichever file's
    /// hash sorted first) for a version whose jar was far larger. A file of a
    /// neighbouring version must not count toward it.
    #[tokio::test]
    async fn test_maven_version_size_is_total_of_its_files_4633() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_id, repo_key, storage_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);

        let dir = "com/example/size4633/demo-lib";
        let pom = bytes::Bytes::from_static(
            br#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.size4633</groupId>
  <artifactId>demo-lib</artifactId>
  <version>1.0.0</version>
</project>"#,
        );
        let jar = bytes::Bytes::from(vec![b'j'; 40_000]);
        let sources = bytes::Bytes::from(vec![b's'; 7_000]);
        let other_version = bytes::Bytes::from(vec![b'o'; 1_000]);
        let uploads = [
            (format!("{dir}/1.0.0/demo-lib-1.0.0.jar"), jar.clone()),
            (format!("{dir}/1.0.0/demo-lib-1.0.0.pom"), pom.clone()),
            (
                format!("{dir}/1.0.0/demo-lib-1.0.0-sources.jar"),
                sources.clone(),
            ),
            (
                format!("{dir}/1.0.01/demo-lib-1.0.01.jar"),
                other_version.clone(),
            ),
        ];
        let mut statuses = Vec::new();
        for (path, body) in &uploads {
            let router = tdh::router_with_auth(super::router(), state.clone(), auth.clone());
            let (status, _) = tdh::send(
                router,
                tdh::put(format!("/{repo_key}/{path}"), body.clone()),
            )
            .await;
            statuses.push((path.clone(), status));
        }

        let sizes: Vec<(String, i64, i64)> = sqlx::query_as(
            r#"
            SELECT pv.version, pv.size_bytes, p.size_bytes
            FROM packages p
            JOIN package_versions pv ON pv.package_id = p.id
            WHERE p.repository_id = $1
              AND p.name = 'com.example.size4633:demo-lib'
            ORDER BY pv.version
            "#,
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .expect("query package catalog");

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        for (path, status) in statuses {
            assert!(status.is_success(), "PUT {path} answered {status}");
        }
        let expected = (jar.len() + pom.len() + sources.len()) as i64;
        let version_size = sizes
            .iter()
            .find(|(v, _, _)| v == "1.0.0")
            .map(|(_, pv, _)| *pv);
        assert_eq!(
            version_size,
            Some(expected),
            "version 1.0.0 must be jar + pom + sources: {sizes:?}"
        );
        let other = sizes
            .iter()
            .find(|(v, _, _)| v == "1.0.01")
            .map(|(_, pv, p)| (*pv, *p));
        assert_eq!(
            other,
            Some((other_version.len() as i64, other_version.len() as i64)),
            "the neighbouring version counts only its own file, and is the \
             package's latest version: {sizes:?}"
        );
    }

    /// Regression for Maven Package API visibility: Maven uploads bypass the
    /// generic ArtifactService path, so the handler itself must populate the
    /// package catalog.
    #[tokio::test]
    async fn test_maven_upload_populates_package_catalog() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_id, repo_key, storage_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), storage_dir.to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state, auth);

        let path = "com/example/catalog/demo-lib/1.2.3/demo-lib-1.2.3.pom";
        let pom = bytes::Bytes::from_static(
            br#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.catalog</groupId>
  <artifactId>demo-lib</artifactId>
  <version>1.2.3</version>
  <name>Demo Lib</name>
  <description>Visible Maven package</description>
</project>"#,
        );
        let (status, body) =
            tdh::send(router, tdh::put(format!("/{}/{}", repo_key, path), pom)).await;

        let row = if status == StatusCode::CREATED {
            sqlx::query_as::<
                _,
                (
                    String,
                    String,
                    Option<String>,
                    Option<serde_json::Value>,
                    String,
                ),
            >(
                r#"
                SELECT p.name, p.version, p.description, p.metadata, pv.version
                FROM packages p
                JOIN package_versions pv ON pv.package_id = p.id
                WHERE p.repository_id = $1
                  AND p.name = 'com.example.catalog:demo-lib'
                "#,
            )
            .bind(repo_id)
            .fetch_optional(&pool)
            .await
            .expect("query package catalog")
        } else {
            None
        };

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        assert_eq!(
            status,
            StatusCode::CREATED,
            "Maven PUT must succeed before catalog assertion. body={}",
            String::from_utf8_lossy(&body)
        );
        let (name, version, description, metadata, version_row) =
            row.expect("Maven upload must create a package catalog row");
        assert_eq!(name, "com.example.catalog:demo-lib");
        assert_eq!(version, "1.2.3");
        assert_eq!(version_row, "1.2.3");
        assert_eq!(description.as_deref(), Some("Visible Maven package"));
        let metadata = metadata.expect("Maven package metadata");
        assert_eq!(metadata["format"], "maven");
        assert_eq!(metadata["groupId"], "com.example.catalog");
        assert_eq!(metadata["artifactId"], "demo-lib");
    }

    /// Publishing a new Maven version must immediately invalidate the cached
    /// `maven-metadata.xml` for that GAV: a GET inside the 60s TTL window must
    /// return the NEW version set (not a stale list) and a NEW ETag. A
    /// conditional GET (`If-None-Match`) must return `304` while the metadata is
    /// unchanged, and stop matching once the version set changes. Regression
    /// guard for the previously unwired invalidation hook (#2079).
    #[tokio::test]
    async fn test_maven_metadata_cache_invalidated_on_publish_2079() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::to_bytes;
        use axum::http::header::{ETAG, IF_NONE_MATCH};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let router = fx.router_with_auth(super::router());

        let ga = "com/example/cacheinval/widget";
        let meta_path = format!("/{}/{}/maven-metadata.xml", fx.repo_key, ga);

        let publish = |ver: &str| {
            let path = format!("/{}/{}/{ver}/widget-{ver}.jar", fx.repo_key, ga);
            (path, bytes::Bytes::from(format!("jar-bytes-{ver}")))
        };
        let etag_of = |resp: &Response| {
            resp.headers()
                .get(ETAG)
                .expect("ETag header present")
                .to_str()
                .expect("ETag is ascii")
                .to_string()
        };
        let cond_get = |etag: &str| {
            Request::builder()
                .method("GET")
                .uri(meta_path.clone())
                .header(IF_NONE_MATCH, etag)
                .body(Body::empty())
                .expect("build conditional GET")
        };

        // Publish 1.0.0.
        let (p1, b1) = publish("1.0.0");
        let (s1, _) = tdh::send(router.clone(), tdh::put(p1, b1)).await;
        assert_eq!(s1, StatusCode::CREATED);

        // First metadata GET: 200, lists 1.0.0 only, and yields an ETag.
        let resp = router
            .clone()
            .oneshot(tdh::get(meta_path.clone()))
            .await
            .expect("metadata GET");
        assert_eq!(resp.status(), StatusCode::OK);
        let etag1 = etag_of(&resp);
        let body1 = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let body1 = String::from_utf8_lossy(&body1);
        assert!(body1.contains("<version>1.0.0</version>"), "body={body1}");
        assert!(!body1.contains("2.0.0"), "unexpected 2.0.0; body={body1}");

        // Conditional GET with the matching ETag -> 304 (cache is serving).
        let resp = router
            .clone()
            .oneshot(cond_get(&etag1))
            .await
            .expect("conditional GET");
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);

        // Publish 2.0.0 within the 60s TTL window. Invalidation (not TTL expiry)
        // must be what makes the new version visible.
        let (p2, b2) = publish("2.0.0");
        let (s2, _) = tdh::send(router.clone(), tdh::put(p2, b2)).await;
        assert_eq!(s2, StatusCode::CREATED);

        // Metadata GET now reflects 2.0.0 immediately with a NEW ETag.
        let resp = router
            .clone()
            .oneshot(tdh::get(meta_path.clone()))
            .await
            .expect("metadata GET after publish");
        assert_eq!(resp.status(), StatusCode::OK);
        let etag2 = etag_of(&resp);
        let body2 = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let body2 = String::from_utf8_lossy(&body2);
        assert!(body2.contains("<version>1.0.0</version>"), "body={body2}");
        assert!(
            body2.contains("<version>2.0.0</version>"),
            "stale metadata after publish (invalidation not wired); body={body2}"
        );
        assert_ne!(
            etag1, etag2,
            "ETag must change once the version set changes"
        );

        // The stale ETag must no longer produce a 304.
        let resp = router
            .clone()
            .oneshot(cond_get(&etag1))
            .await
            .expect("stale conditional GET");
        assert_eq!(resp.status(), StatusCode::OK);

        fx.teardown().await;
    }

    /// The generated `maven-metadata.xml` must not depend on the order Postgres
    /// returns the version rows in, which changes with the query plan: a sort
    /// returns them in text order, a hash aggregate in hash order. The pairs
    /// below are equal to Maven 3.9, so the row order used to pick `<latest>`,
    /// `<release>` and the `<versions>` order (#7429).
    #[tokio::test]
    async fn test_generated_metadata_ignores_the_row_order_of_the_query_plan() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let ga = "com/example/roworder/widget";
        for major in 1..=6 {
            for ver in [format!("{major}.0"), format!("{major}.0.0")] {
                let path = format!("/{}/{ga}/{ver}/widget-{ver}.jar", fx.repo_key);
                let body = bytes::Bytes::from(format!("jar-bytes-{ver}"));
                let router = fx.router_with_auth(super::router());
                let (status, _) = tdh::send(router, tdh::put(path, body)).await;
                assert_eq!(status, StatusCode::CREATED);
            }
        }

        let mut bodies = Vec::new();
        for disabled_plan in ["enable_hashagg", "enable_sort"] {
            let options = (*fx.pool.connect_options())
                .clone()
                .options([(disabled_plan, "off")]);
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .connect_with(options)
                .await
                .expect("connect with a planner setting");
            let state = tdh::build_state(pool.clone(), fx.storage_dir.to_str().unwrap());
            let auth = tdh::make_auth(fx.user_id, &fx.username);
            let router = tdh::router_with_auth(super::router(), state, auth);
            super::invalidate_maven_metadata_cache(fx.repo_id, "com.example.roworder", "widget")
                .await;
            let uri = format!("/{}/{ga}/maven-metadata.xml", fx.repo_key);
            let (status, body) = tdh::send(router, tdh::get(uri)).await;
            assert_eq!(status, StatusCode::OK);
            bodies.push(String::from_utf8_lossy(&body).into_owned());
            pool.close().await;
        }
        fx.teardown().await;

        assert!(
            bodies[0].contains("<latest>6.0.0</latest>"),
            "{}",
            bodies[0]
        );
        assert_eq!(bodies[0], bodies[1], "the query plan changed the metadata");
    }

    /// Maven uploads must keep a physical artifact row for every uploaded
    /// asset path. The package catalog groups them into one package, but the
    /// `artifacts` table is the canonical ledger used by exact-path APIs,
    /// checksums, scanning, and replication.
    #[tokio::test]
    async fn test_maven_upload_indexes_each_physical_artifact_path() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        use std::collections::BTreeSet;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };

        let router = fx.router_with_auth(super::router());
        let base = "com/example/ledger/demo/1.0.0";
        let uploads = vec![
            (
                format!("{base}/demo-1.0.0-javadoc.jar"),
                bytes::Bytes::from_static(b"javadocs"),
            ),
            (
                format!("{base}/demo-1.0.0-sources.jar"),
                bytes::Bytes::from_static(b"sources"),
            ),
            (
                format!("{base}/demo-1.0.0.jar"),
                bytes::Bytes::from_static(b"jar-bytes"),
            ),
            (
                format!("{base}/demo-1.0.0.module"),
                bytes::Bytes::from_static(br#"{"formatVersion":"1.1"}"#),
            ),
            (
                format!("{base}/demo-1.0.0.pom"),
                bytes::Bytes::from_static(
                    br#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.ledger</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <description>Physical artifact ledger test</description>
</project>"#,
                ),
            ),
            (
                format!("{base}/demo-1.0.0-linux-x86_64.jar"),
                bytes::Bytes::from_static(b"classifier"),
            ),
            (
                format!("{base}/demo-1.0.0.tgz"),
                bytes::Bytes::from_static(b"tgz-bytes"),
            ),
        ];

        for (path, body) in &uploads {
            let (status, response_body) = tdh::send(
                router.clone(),
                tdh::put(format!("/{}/{}", fx.repo_key, path), body.clone()),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CREATED,
                "Maven PUT must create {path}; body={}",
                String::from_utf8_lossy(&response_body)
            );
        }

        let expected_paths: Vec<String> = uploads.iter().map(|(p, _)| p.clone()).collect();
        let rows: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
            r#"
            SELECT path, storage_key, checksum_sha1, checksum_md5
            FROM artifacts
            WHERE repository_id = $1
              AND path = ANY($2)
              AND is_deleted = false
            "#,
        )
        .bind(fx.repo_id)
        .bind(&expected_paths)
        .fetch_all(&fx.pool)
        .await
        .expect("query Maven artifact rows");
        let actual_paths: BTreeSet<String> = rows.iter().map(|r| r.0.clone()).collect();
        let expected_set: BTreeSet<String> = expected_paths.iter().cloned().collect();
        assert_eq!(actual_paths, expected_set);
        for (path, storage_key, sha1, md5) in &rows {
            assert_eq!(storage_key, &format!("maven/{path}"));
            assert!(sha1.as_deref().is_some_and(|v| v.len() == 40));
            assert!(md5.as_deref().is_some_and(|v| v.len() == 32));
        }

        let metadata_rows: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM artifact_metadata am
            JOIN artifacts a ON a.id = am.artifact_id
            WHERE a.repository_id = $1
              AND a.path = ANY($2)
              AND am.format = 'maven'
            "#,
        )
        .bind(fx.repo_id)
        .bind(&expected_paths)
        .fetch_one(&fx.pool)
        .await
        .expect("count Maven metadata rows");
        assert_eq!(metadata_rows, expected_paths.len() as i64);

        let (package_count, version_count): (i64, i64) = sqlx::query_as(
            r#"
            SELECT
              COUNT(DISTINCT p.id)::bigint,
              COUNT(DISTINCT pv.id)::bigint
            FROM packages p
            JOIN package_versions pv ON pv.package_id = p.id
            WHERE p.repository_id = $1
              AND p.name = 'com.example.ledger:demo'
              AND pv.version = '1.0.0'
            "#,
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("count Maven package rows");
        assert_eq!(package_count, 1);
        assert_eq!(version_count, 1);

        fx.teardown().await;
    }

    /// #5649 / #5650: a Maven deploy against an object store that is out of
    /// space answers `507 STORAGE_FULL`, and against one that cannot be
    /// reached `503 STORAGE_UNAVAILABLE` with `Retry-After`; neither body
    /// carries the store's own error text. Before the fix both were
    /// `500 STORAGE_ERROR`.
    #[tokio::test]
    async fn test_maven_put_maps_storage_full_and_outage_5650() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        let base = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let path = "com/example/full5650/demo/1.0.0/demo-1.0.0.jar";

        for (message, want_status, want_code) in [
            (
                tdh::minio_quota_exceeded_error(),
                StatusCode::INSUFFICIENT_STORAGE,
                "STORAGE_FULL",
            ),
            (
                tdh::minio_unreachable_error(),
                StatusCode::SERVICE_UNAVAILABLE,
                "STORAGE_UNAVAILABLE",
            ),
        ] {
            let state = tdh::route_repo_to_failing_storage(&pool, &base, repo_id, &message).await;
            let router =
                tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));
            let (status, body, headers) = tdh::send_with_headers(
                router,
                tdh::put(
                    format!("/{repo_key}/{path}"),
                    bytes::Bytes::from_static(b"jar-bytes-5650"),
                ),
            )
            .await;
            assert_eq!(
                status,
                want_status,
                "Maven PUT: {}",
                String::from_utf8_lossy(&body)
            );
            let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON error body");
            assert_eq!(json["code"], want_code);
            assert_eq!(
                headers.contains_key(axum::http::header::RETRY_AFTER),
                want_status == StatusCode::SERVICE_UNAVAILABLE,
                "Retry-After goes on the 503 only"
            );
            tdh::assert_no_storage_backend_text("Maven PUT", &body);
        }

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
    }

    /// #2624: on a shared cloud namespace (registered "s3" backend) Maven
    /// uploads must write REPO-SCOPED storage keys (`maven/{repo_id}/{path}`)
    /// so the same coordinate in two repositories can never collide on one
    /// physical object — and every read path (row-anchored artifact download,
    /// row-less checksum sidecar) must resolve the scoped object back, and the
    /// verbatim maven-metadata.xml upload must land at its scoped key.
    #[tokio::test]
    async fn test_cloud_upload_uses_repo_scoped_key_2624() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set cloud backend");
        let (user_id, username) = tdh::create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let router =
            tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));

        // -- Artifact upload lands at the repo-scoped key, and ONLY there.
        let path = "com/example/scoped2624/demo/1.0.0/demo-1.0.0.jar";
        let jar = bytes::Bytes::from_static(b"scoped-jar-bytes-2624");
        let (status, body) = tdh::send(
            router.clone(),
            tdh::put(format!("/{repo_key}/{path}"), jar.clone()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "PUT failed: {}",
            String::from_utf8_lossy(&body)
        );

        let scoped_key = format!("maven/{repo_id}/{path}");
        let db_key: String = sqlx::query_scalar(
            "SELECT storage_key FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo_id)
        .bind(path)
        .fetch_one(&pool)
        .await
        .expect("artifact row");
        assert_eq!(
            db_key, scoped_key,
            "artifact row must record the repo-scoped physical key"
        );
        {
            let objects = mem.objects.lock().unwrap();
            assert!(
                objects.contains_key(&scoped_key),
                "bytes must live at the repo-scoped key"
            );
            assert!(
                !objects.contains_key(&format!("maven/{path}")),
                "the legacy flat key must NOT be written"
            );
        }

        // -- Row-anchored download resolves the recorded scoped key.
        let (status, body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{path}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, jar);

        // -- Row-less checksum sidecar: stored scoped, served via the scoped
        //    read candidate (no attribution row needed). It names the jar's
        //    real digest: a sidecar of a stored artifact must (#5665).
        let sha1_path = format!("{path}.sha1");
        let sha1 = bytes::Bytes::from(compute_checksum(&jar, ChecksumType::Sha1));
        let (status, _) = tdh::send(
            router.clone(),
            tdh::put(format!("/{repo_key}/{sha1_path}"), sha1.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(mem
            .objects
            .lock()
            .unwrap()
            .contains_key(&format!("maven/{repo_id}/{sha1_path}")));
        let (status, body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{sha1_path}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, sha1);

        // -- Verbatim maven-metadata.xml is stored under the scoped key.
        let meta_path = "com/example/scoped2624/demo/maven-metadata.xml";
        let meta = bytes::Bytes::from_static(
            b"<metadata><groupId>com.example.scoped2624</groupId>\
              <artifactId>demo</artifactId><versioning><versions>\
              <version>1.0.0</version></versions></versioning></metadata>",
        );
        let (status, _) = tdh::send(
            router.clone(),
            tdh::put(format!("/{repo_key}/{meta_path}"), meta.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(mem
            .objects
            .lock()
            .unwrap()
            .contains_key(&format!("maven/{repo_id}/{meta_path}")));
        // The version index is built from the rows (#6974).
        let (status, body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{meta_path}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("<version>1.0.0</version>"));

        let _ = sqlx::query("DELETE FROM maven_flat_object_owner WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;
    }

    /// Install a BEFORE INSERT OR UPDATE trigger on `artifact_metadata` that
    /// runs `body` (PL/pgSQL statements) for rows whose metadata mentions
    /// `artifact_id`, so a test can fail or delay the ledger write of exactly
    /// one coordinate without touching any other test sharing the database
    /// (#4837). Returns the trigger's name, which is also its function's.
    async fn install_maven_metadata_fault_4837(
        pool: &sqlx::PgPool,
        suffix: &str,
        artifact_id: &str,
        declare: &str,
        body: &str,
    ) -> String {
        let func = format!("ak_test_meta_fault_{suffix}");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE OR REPLACE FUNCTION {func}() RETURNS trigger LANGUAGE plpgsql AS $f$ \
             {declare} BEGIN \
               IF NEW.metadata::text LIKE '%{artifact_id}%' THEN {body} END IF; \
               RETURN NEW; \
             END $f$"
        )))
        .execute(pool)
        .await
        .expect("create fault function");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER {func} BEFORE INSERT OR UPDATE ON artifact_metadata \
             FOR EACH ROW EXECUTE FUNCTION {func}()"
        )))
        .execute(pool)
        .await
        .expect("create fault trigger");
        func
    }

    /// Install a BEFORE INSERT OR UPDATE trigger on `artifacts` that runs
    /// `body` for the row whose SHA-256 is `checksum_sha256` (#4892). A test
    /// uses it to park one upload inside its publish transaction -- after the
    /// upsert and therefore while it holds the per-key publish lock -- without
    /// delaying any other artifact. Returns the trigger's name.
    async fn install_maven_artifact_fault_4892(
        pool: &sqlx::PgPool,
        suffix: &str,
        checksum_sha256: &str,
        body: &str,
    ) -> String {
        crate::api::handlers::test_db_helpers::install_artifact_row_fault(
            pool,
            suffix,
            checksum_sha256,
            "BEFORE",
            body,
        )
        .await
    }

    /// #4837 (a): a hosted upload on the repo-scoped key scheme whose ledger
    /// transaction fails must not leave its bytes downloadable. The object is
    /// written inside the transaction, so without the cleanup the rollback
    /// left the jar at `maven/{repo_id}/{path}` and the scoped storage fallback
    /// served it with a 200 although the client was told the deploy failed.
    /// The retry with the fault removed is the positive control: it proves
    /// the key layout the absence check looks at.
    #[tokio::test]
    async fn test_failed_hosted_upload_leaves_no_downloadable_object_4837() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set cloud backend");
        let (user_id, username) = tdh::create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let router =
            tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let aid = format!("orphan4837x{}", &suffix[..12]);
        let fault = install_maven_metadata_fault_4837(
            &pool,
            &suffix,
            &aid,
            "",
            "RAISE EXCEPTION 'injected artifact_metadata failure (#4837)';",
        )
        .await;

        let path = format!("com/example/orphan4837/{aid}/1.0.0/{aid}-1.0.0.jar");
        let scoped_key = format!("maven/{repo_id}/{path}");
        let jar = bytes::Bytes::from_static(b"rejected-jar-bytes-4837");
        let (put_status, _) = tdh::send(
            router.clone(),
            tdh::put(format!("/{repo_key}/{path}"), jar.clone()),
        )
        .await;
        tdh::drop_test_trigger(&pool, "artifact_metadata", &fault, &fault).await;
        let object_left = mem.objects.lock().unwrap().contains_key(&scoped_key);
        let live_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(repo_id)
        .bind(&path)
        .fetch_one(&pool)
        .await
        .expect("count rows");
        let (get_status, _) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{path}"))).await;

        // Positive control: with the fault gone the same PUT publishes at the
        // very key the absence check above looked at.
        let retry = bytes::Bytes::from_static(b"accepted-jar-bytes-4837");
        let (retry_status, _) = tdh::send(
            router.clone(),
            tdh::put(format!("/{repo_key}/{path}"), retry.clone()),
        )
        .await;
        let retry_stored = mem.objects.lock().unwrap().get(&scoped_key).cloned();
        let (retry_get, retry_body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{path}"))).await;

        let _ = sqlx::query("DELETE FROM maven_flat_object_owner WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;

        assert!(
            put_status.is_server_error(),
            "the upload whose metadata write failed must fail, got {put_status}"
        );
        assert_eq!(live_rows, 0, "the failed upload must leave no live row");
        assert!(
            !object_left,
            "#4837: the failed upload's object must be removed from {scoped_key}"
        );
        assert_eq!(
            get_status,
            StatusCode::NOT_FOUND,
            "#4837: the rejected deploy must not be downloadable"
        );
        assert_eq!(retry_status, StatusCode::CREATED, "retry must publish");
        assert_eq!(
            retry_stored,
            Some(retry.clone()),
            "retry lands at the scoped key"
        );
        assert_eq!(retry_get, StatusCode::OK);
        assert_eq!(retry_body, retry);
    }

    /// #4837 (b): the repo-scoped storage fallback in `serve_artifact` exists
    /// for the row-less puts only. An object at the scoped key of a real
    /// artifact coordinate with no `artifacts` row was never published and
    /// must 404, while a checksum sidecar and a stored `maven-metadata.xml`
    /// with no version index at their scoped keys are still served (the
    /// controls).
    #[tokio::test]
    async fn test_scoped_object_without_row_is_not_served_4837() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set cloud backend");
        let (user_id, username) = tdh::create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let router =
            tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));

        let jar_path = "com/example/rowless4837/demo/1.0.0/demo-1.0.0.jar";
        let pom_path = "com/example/rowless4837/demo/1.0.0/demo-1.0.0.pom";
        let sha1_path = format!("{jar_path}.sha1");
        let meta_path = "com/example/rowless4837/demo/maven-metadata.xml";
        let sha1 = bytes::Bytes::from_static(b"0123456789abcdef0123456789abcdef01234567");
        // A document with no version index: a version index is built from the
        // rows and never read from storage (#6974).
        let meta = bytes::Bytes::from_static(
            b"<metadata><plugins><plugin><name>Demo</name><prefix>demo</prefix>\
              <artifactId>demo-maven-plugin</artifactId></plugin></plugins></metadata>",
        );
        {
            let mut objects = mem.objects.lock().unwrap();
            objects.insert(
                format!("maven/{repo_id}/{jar_path}"),
                bytes::Bytes::from_static(b"never-published-jar"),
            );
            objects.insert(
                format!("maven/{repo_id}/{pom_path}"),
                bytes::Bytes::from_static(b"<project/>"),
            );
            objects.insert(format!("maven/{repo_id}/{sha1_path}"), sha1.clone());
            objects.insert(format!("maven/{repo_id}/{meta_path}"), meta.clone());
        }

        let (jar_status, _) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{jar_path}"))).await;
        let (pom_status, _) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{pom_path}"))).await;
        let (sha1_status, sha1_body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{sha1_path}"))).await;
        let (meta_status, meta_body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{meta_path}"))).await;

        tdh::cleanup(&pool, repo_id, user_id).await;

        assert_eq!(
            jar_status,
            StatusCode::NOT_FOUND,
            "#4837: a scoped jar with no artifacts row was never published"
        );
        assert_eq!(
            pom_status,
            StatusCode::NOT_FOUND,
            "#4837: a scoped pom with no artifacts row was never published"
        );
        assert_eq!(
            sha1_status,
            StatusCode::OK,
            "scoped checksum sidecar served"
        );
        assert_eq!(sha1_body, sha1);
        assert_eq!(
            meta_status,
            StatusCode::OK,
            "scoped maven-metadata.xml served"
        );
        assert_eq!(meta_body, meta);
    }

    /// #4837 review: the failed-publish cleanup must not destroy the bytes of
    /// an overlapping first publish of the same coordinate. Both PUTs share
    /// one storage key. The trigger numbers the metadata writes for this
    /// artifactId: write 1 sleeps and raises, write 2 sleeps and succeeds.
    /// PUT 2 starts while PUT 1 is inside its transaction. Since #4892 PUT 2
    /// waits on the publish lock before it writes, so PUT 1's cleanup can only
    /// run before PUT 2's write or after PUT 2 commits. The test still guards
    /// the outcome: the failed publisher must not delete the winner's object
    /// and the winner must commit a row whose bytes are present.
    #[tokio::test]
    async fn test_failed_publish_cleanup_spares_overlapping_publish_4837() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        use tower::ServiceExt;

        // Two uploads in flight plus the cleanup: more than the default
        // three-connection test pool.
        let Some(pool) = crate::testing::try_pool_with(8).await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set cloud backend");
        let (user_id, username) = tdh::create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let router =
            tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let aid = format!("race4837x{}", &suffix[..12]);
        let seq = format!("ak_test_race_seq_{suffix}");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SEQUENCE {seq}")))
            .execute(&pool)
            .await
            .expect("create sequence");
        let fault = install_maven_metadata_fault_4837(
            &pool,
            &suffix,
            &aid,
            "DECLARE n bigint;",
            &format!(
                "n := nextval('{seq}'); \
                 IF n = 1 THEN PERFORM pg_sleep(2); \
                   RAISE EXCEPTION 'injected artifact_metadata failure (first publisher)'; \
                 ELSIF n = 2 THEN PERFORM pg_sleep(2); END IF;"
            ),
        )
        .await;

        let path = format!("com/example/race4837/{aid}/1.0.0/{aid}-1.0.0.jar");
        let scoped_key = format!("maven/{repo_id}/{path}");
        let first = bytes::Bytes::from_static(b"first-publisher-bytes-4837");
        let second = bytes::Bytes::from_static(b"second-publisher-bytes-4837");
        let put1 = tokio::spawn(
            router
                .clone()
                .oneshot(tdh::put(format!("/{repo_key}/{path}"), first.clone())),
        );
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        let put2 = tokio::spawn(
            router
                .clone()
                .oneshot(tdh::put(format!("/{repo_key}/{path}"), second.clone())),
        );
        let status1 = put1.await.expect("join put 1").expect("put 1").status();
        let status2 = put2.await.expect("join put 2").expect("put 2").status();

        tdh::drop_test_trigger(&pool, "artifact_metadata", &fault, &fault).await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SEQUENCE IF EXISTS {seq}"
        )))
        .execute(&pool)
        .await;
        let stored = mem.objects.lock().unwrap().get(&scoped_key).cloned();
        let live_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(repo_id)
        .bind(&path)
        .fetch_one(&pool)
        .await
        .expect("count rows");
        let (get_status, get_body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{path}"))).await;

        let _ = sqlx::query("DELETE FROM maven_flat_object_owner WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;

        assert!(
            status1.is_server_error(),
            "the first publisher's metadata write failed, got {status1}"
        );
        assert_eq!(
            status2,
            StatusCode::CREATED,
            "the second publisher must win"
        );
        assert_eq!(live_rows, 1, "exactly the winner's row is live");
        assert_eq!(
            stored,
            Some(second.clone()),
            "the failed publisher's cleanup must not delete the winner's object"
        );
        assert_eq!(get_status, StatusCode::OK, "the published jar is served");
        assert_eq!(get_body, second);
    }

    #[tokio::test]
    async fn test_maven_publish_lock_cap_and_restore_7445() {
        let Some(pool) = crate::testing::try_pool_with(2).await else {
            return;
        };
        let options = (*pool.connect_options())
            .clone()
            .options([("lock_timeout", "1min")]);
        let uploads = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .expect("long lock timeout");
        let repo = Uuid::new_v4();
        let mut holder = pool.begin().await.expect("begin holder");
        super::lock_maven_publish_key(&mut holder, repo, "filesystem", "held")
            .await
            .expect("hold the target key");
        let response = tokio::time::timeout(
            Duration::from_secs(20),
            super::begin_maven_publish(&uploads, repo, "filesystem", "held"),
        )
        .await
        .expect("publish wait was not capped")
        .expect_err("key is held");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        holder.rollback().await.expect("release key");

        let mut tx = super::begin_maven_publish(&uploads, repo, "filesystem", "held")
            .await
            .expect("retry after release");
        let setting: String = sqlx::query_scalar("SHOW lock_timeout")
            .fetch_one(&mut *tx)
            .await
            .expect("read restored timeout");
        assert_eq!(setting, "1min", "publish cap leaked into later statements");
        tx.rollback().await.expect("release retry");
    }

    /// Hold a real publish lock beyond the operator's shorter deadline.
    /// The timeout path must not re-enter cleanup and wait for the same key.
    #[tokio::test]
    async fn test_maven_publish_lock_timeout_7445() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let options = (*pool.connect_options())
            .clone()
            .options([("lock_timeout", "500ms")]);
        let uploads = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .expect("short lock timeout");
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set cloud backend");
        let (user_id, username) = tdh::create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(uploads, "s3");
        let router =
            tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));
        let path = "org/example/demo/1.0/demo-1.0.jar";
        let key = format!("maven/{repo_id}/{path}");
        let put = |path: &str, body: &'static [u8]| {
            tdh::put(format!("/{repo_key}/{path}"), Bytes::from_static(body))
        };
        let mut holder = pool.begin().await.expect("begin holder");
        super::lock_maven_publish_key(&mut holder, repo_id, "s3", &key)
            .await
            .expect("hold the target key");

        let (status, _, headers) = tokio::time::timeout(
            Duration::from_secs(5),
            tdh::send_with_headers(router.clone(), put(path, b"timed out")),
        )
        .await
        .expect("PUT ignored the shorter lock timeout or waited again in cleanup");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            headers[axum::http::header::RETRY_AFTER],
            crate::error::RETRY_AFTER_SECS_ON_503
        );
        assert!(!mem.objects.lock().unwrap().contains_key(&key));
        let residue: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM artifacts WHERE repository_id = $1 AND path = $2) \
             OR EXISTS (SELECT 1 FROM maven_flat_object_owner WHERE storage_backend = 's3' AND storage_key = $3)",
        )
        .bind(repo_id)
        .bind(path)
        .bind(&key)
        .fetch_one(&pool)
        .await
        .expect("check publish state");
        assert!(!residue, "a timed-out PUT left a row or ownership claim");

        let other = "org/example/demo/2.0/demo-2.0.jar";
        assert_eq!(
            tdh::send(router.clone(), put(other, b"other")).await.0,
            StatusCode::CREATED
        );
        holder.rollback().await.expect("release key");
        assert_eq!(
            tdh::send(router.clone(), put(path, b"winner")).await.0,
            StatusCode::CREATED
        );
        assert_eq!(
            tdh::send(router, put(path, b"loser")).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            mem.objects.lock().unwrap().get(&key),
            Some(&Bytes::from_static(b"winner"))
        );

        sqlx::query("DELETE FROM maven_flat_object_owner WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("clean up claims");
        tdh::cleanup(&pool, repo_id, user_id).await;
    }

    /// #4892: the publish lock must be taken before the storage write. While a
    /// concurrent holder owns the lock, an upload may stage its body, but
    /// it must not put the object yet. A second upload of an immutable
    /// coordinate in this window used to overwrite the
    /// eventual winner's bytes before losing the row insert.
    #[tokio::test]
    async fn test_publish_takes_lock_before_storing_4892() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        use tower::ServiceExt;

        let Some(pool) = crate::testing::try_pool_with(6).await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set cloud backend");
        let (user_id, username) = tdh::create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let router =
            tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));

        let path = "com/example/lock4892/demo/1.0.0/demo-1.0.0.jar";
        let scoped_key = format!("maven/{repo_id}/{path}");
        let jar = bytes::Bytes::from_static(b"locked-before-store-jar-4892");
        let _ = sqlx::query(
            "DELETE FROM maven_flat_object_owner \
             WHERE storage_backend = 's3' AND storage_key = $1",
        )
        .bind(&scoped_key)
        .execute(&pool)
        .await;

        let mut holder = pool.begin().await.expect("lock holder tx");
        super::lock_maven_publish_key(&mut holder, repo_id, "s3", &scoped_key)
            .await
            .expect("take publish lock");
        let put = tokio::spawn(
            router
                .clone()
                .oneshot(tdh::put(format!("/{repo_key}/{path}"), jar.clone())),
        );

        // Wait for the actual lock barrier. The claim is now made inside
        // the transaction, so another connection cannot observe it yet.
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted \
                     AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
                )
                .fetch_one(&mut *holder)
                .await
                .expect("check publish waiter");
                if waiting {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("upload never waited for the publish lock");
        let stored_while_locked = mem.objects.lock().unwrap().contains_key(&scoped_key);
        holder.commit().await.expect("release publish lock");

        let status = put.await.expect("join put").expect("put").status();
        let stored = mem.objects.lock().unwrap().get(&scoped_key).cloned();
        let claim_owner: Option<uuid::Uuid> = sqlx::query_scalar(
            "SELECT repository_id FROM maven_flat_object_owner \
             WHERE storage_backend = 's3' AND storage_key = $1",
        )
        .bind(&scoped_key)
        .fetch_optional(&pool)
        .await
        .expect("read claim");
        let (get_status, get_body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{path}"))).await;

        let _ = sqlx::query("DELETE FROM maven_flat_object_owner WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;

        assert!(
            !stored_while_locked,
            "#4892: the object must not be stored while another holder owns the publish lock"
        );
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(stored, Some(jar.clone()));
        assert_eq!(claim_owner, Some(repo_id));
        assert_eq!(get_status, StatusCode::OK);
        assert_eq!(get_body, jar);
    }

    /// #4892 review: the storage write runs inside the publish transaction, so
    /// it must come before the repository-wide row locks that transaction
    /// takes (the usage-ledger rows the commit-time apply updates since #5084,
    /// and the quota admission's ledger and project rows). Otherwise every hosted
    /// Maven upload into one repository waits for any other one's object
    /// write, holding a pool connection while it waits. The test holds the
    /// repository's ledger row lock and requires the upload to store its
    /// object anyway, then lets the commit through.
    #[tokio::test]
    async fn test_publish_stores_before_repository_ledger_lock_4892() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        use tower::ServiceExt;

        let Some(pool) = crate::testing::try_pool_with(6).await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set cloud backend");
        let (user_id, username) = tdh::create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let router =
            tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));

        let path = "com/example/ledger4892/demo/1.0.0/demo-1.0.0.jar";
        let scoped_key = format!("maven/{repo_id}/{path}");
        let jar = bytes::Bytes::from_static(b"stored-before-ledger-lock-4892");

        sqlx::query(
            "INSERT INTO repository_usage_ledger (repository_id) VALUES ($1) \
             ON CONFLICT (repository_id) DO NOTHING",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("seed ledger row");
        let mut holder = pool.begin().await.expect("ledger holder tx");
        sqlx::query("SELECT 1 FROM repository_usage_ledger WHERE repository_id = $1 FOR UPDATE")
            .bind(repo_id)
            .execute(&mut *holder)
            .await
            .expect("lock ledger row");

        let put = tokio::spawn(
            router
                .clone()
                .oneshot(tdh::put(format!("/{repo_key}/{path}"), jar.clone())),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut stored_while_locked = false;
        while std::time::Instant::now() < deadline {
            if mem.objects.lock().unwrap().contains_key(&scoped_key) {
                stored_while_locked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let finished_while_locked = put.is_finished();
        holder.commit().await.expect("release ledger lock");

        let status = put.await.expect("join put").expect("put").status();
        let (get_status, get_body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{path}"))).await;

        let _ = sqlx::query("DELETE FROM maven_flat_object_owner WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;

        assert!(
            stored_while_locked,
            "the object write must not wait for the repository's usage-ledger row lock"
        );
        assert!(
            !finished_while_locked,
            "the artifacts insert does take the ledger row lock, so the upload \
             cannot have committed while the test held it"
        );
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(get_status, StatusCode::OK);
        assert_eq!(get_body, jar);
    }

    /// #4892: two concurrent first uploads of one immutable release coordinate.
    /// The trigger parks the first upload after its upsert -- while it holds the
    /// publish lock -- and the sequence (non-transactional, so visible before
    /// commit) tells the test when to start the second. On the pre-fix ordering
    /// the second upload writes the same key before it blocks on the lock,
    /// replacing the winner's bytes while still losing the row insert; the
    /// committed row then names bytes that are not in storage. With the write
    /// under the lock, the loser never reaches storage at all.
    #[tokio::test]
    async fn test_concurrent_first_upload_loser_cannot_replace_winner_bytes_4892() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        use tower::ServiceExt;

        let Some(pool) = crate::testing::try_pool_with(8).await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set cloud backend");
        let (user_id, username) = tdh::create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let router =
            tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let aid = format!("race4892x{}", &suffix[..12]);
        let seq = format!("ak_test_race_seq_{suffix}");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SEQUENCE {seq}")))
            .execute(&pool)
            .await
            .expect("create sequence");

        let path = format!("com/example/race4892/{aid}/1.0.0/{aid}-1.0.0.jar");
        let scoped_key = format!("maven/{repo_id}/{path}");
        let first = bytes::Bytes::from_static(b"winner-release-bytes-4892");
        let second = bytes::Bytes::from_static(b"loser-release-bytes-4892");
        let first_sha = proxy_helpers::sha256_hex(&first);

        let fault = install_maven_artifact_fault_4892(
            &pool,
            &suffix,
            &first_sha,
            &format!("PERFORM nextval('{seq}'); PERFORM pg_sleep(4);"),
        )
        .await;
        let _ = sqlx::query(
            "DELETE FROM maven_flat_object_owner \
             WHERE storage_backend = 's3' AND storage_key = $1",
        )
        .bind(&scoped_key)
        .execute(&pool)
        .await;

        let put1 = tokio::spawn(
            router
                .clone()
                .oneshot(tdh::put(format!("/{repo_key}/{path}"), first.clone())),
        );
        // Wait until the first upload is inside its upsert, i.e. it holds the
        // publish lock. The sequence is non-transactional, so `is_called`
        // flips before the transaction commits.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let parked: bool =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT is_called FROM {seq}")))
                    .fetch_one(&pool)
                    .await
                    .expect("read race sequence");
            if parked {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the first upload never reached its publish upsert"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let put2 = tokio::spawn(
            router
                .clone()
                .oneshot(tdh::put(format!("/{repo_key}/{path}"), second.clone())),
        );
        // Pre-fix, the loser stores its bytes during this window, before its
        // transaction waits for the winner's lock.
        tokio::time::sleep(std::time::Duration::from_millis(1000)).await;

        let status1 = put1.await.expect("join put 1").expect("put 1").status();
        let status2 = put2.await.expect("join put 2").expect("put 2").status();

        tdh::drop_test_trigger(&pool, "artifacts", &fault, &fault).await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SEQUENCE IF EXISTS {seq}"
        )))
        .execute(&pool)
        .await;

        let stored = mem.objects.lock().unwrap().get(&scoped_key).cloned();
        let live_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(repo_id)
        .bind(&path)
        .fetch_one(&pool)
        .await
        .expect("count rows");
        let row_sha256: Option<String> = sqlx::query_scalar(
            "SELECT checksum_sha256 FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(repo_id)
        .bind(&path)
        .fetch_optional(&pool)
        .await
        .expect("read row checksum");
        let (get_status, get_body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{path}"))).await;

        let _ = sqlx::query("DELETE FROM maven_flat_object_owner WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;

        assert_eq!(status1, StatusCode::CREATED, "the first publisher wins");
        assert_eq!(
            status2,
            StatusCode::CONFLICT,
            "the second publisher is rejected"
        );
        assert_eq!(live_rows, 1, "exactly the winner's row is live");
        assert_eq!(
            row_sha256.as_deref(),
            Some(first_sha.as_str()),
            "the committed row names the winner's checksum"
        );
        assert_eq!(
            stored,
            Some(first.clone()),
            "#4892: the loser must not replace the winner's stored bytes"
        );
        assert_eq!(get_status, StatusCode::OK, "the published jar is served");
        assert_eq!(get_body, first);
    }

    /// #3181: `HEAD` on a Maven artifact served from a presigned-redirect
    /// backend must NOT be answered with a 302.
    ///
    /// The Maven router registers only `get(..)`/`put(..)`, so axum answers a
    /// HEAD by running the GET handler — which short-circuits into a presigned
    /// redirect for blob extensions. A presigned URL is signed for one HTTP
    /// method, so the client's follow-up HEAD against that URL is rejected with
    /// 403 by the object store. Maven itself never HEADs an artifact, but
    /// Gradle does before every download, so this breaks Gradle builds against
    /// any repository with `S3_REDIRECT_DOWNLOADS` enabled.
    ///
    /// Drives the real router so the assertion covers the wiring, not just the
    /// helper. The GET arms are the negative control: they must still 302, or
    /// a "fix" that just turned presigning off would pass.
    #[tokio::test]
    async fn test_head_is_not_presigned_redirect_3181() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set cloud backend");
        let (user_id, username) = tdh::create_user(&pool).await;
        let (state, _mem) = tdh::build_state_with_presigning_cloud(pool.clone(), "s3");
        let router =
            tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));

        let path = "com/example/head3181/demo/1.0.0/demo-1.0.0.jar";
        let jar = bytes::Bytes::from_static(b"head-3181-jar-bytes");
        let (status, body) = tdh::send(
            router.clone(),
            tdh::put(format!("/{repo_key}/{path}"), jar.clone()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "PUT failed: {}",
            String::from_utf8_lossy(&body)
        );

        // Negative control FIRST: presigning really is active on this router,
        // so the HEAD assertion below is not passing for the trivial reason.
        let (get_status, _, get_headers) =
            tdh::send_with_headers(router.clone(), tdh::get(format!("/{repo_key}/{path}"))).await;
        assert_eq!(
            get_status,
            StatusCode::FOUND,
            "GET on a hosted .jar must still redirect to the presigned URL"
        );
        let location = get_headers
            .get(axum::http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            location.contains("X-Amz-Signature"),
            "GET must redirect to a signed URL, got {location}"
        );

        let (head_status, head_body, head_headers) =
            tdh::send_with_headers(router.clone(), tdh::head(format!("/{repo_key}/{path}"))).await;

        // The .pom sidecar is not redirect-eligible, so its HEAD exercises the
        // path that already worked; it must be unchanged by this fix.
        let pom_path = "com/example/head3181/demo/1.0.0/demo-1.0.0.pom";
        let pom = bytes::Bytes::from_static(b"<project/>");
        let (pom_put, _) = tdh::send(
            router.clone(),
            tdh::put(format!("/{repo_key}/{pom_path}"), pom.clone()),
        )
        .await;
        let (pom_head_status, _, _) =
            tdh::send_with_headers(router.clone(), tdh::head(format!("/{repo_key}/{pom_path}")))
                .await;

        let _ = sqlx::query("DELETE FROM maven_flat_object_owner WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_id, user_id).await;

        assert_ne!(
            head_status,
            StatusCode::FOUND,
            "#3181: HEAD must not return a 302 to a method-scoped presigned URL"
        );
        assert_eq!(
            head_status,
            StatusCode::OK,
            "HEAD must answer with the artifact's metadata"
        );
        assert!(
            head_headers.get(axum::http::header::LOCATION).is_none(),
            "HEAD must carry no Location header"
        );
        assert_eq!(
            head_headers
                .get(axum::http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some(jar.len().to_string().as_str()),
            "HEAD must advertise the artifact's real Content-Length"
        );
        assert_eq!(
            head_headers
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/java-archive"),
            "HEAD must advertise the artifact's Content-Type"
        );
        assert!(
            head_body.is_empty(),
            "a HEAD response carries no body, got {} bytes",
            head_body.len()
        );

        assert_eq!(pom_put, StatusCode::CREATED, "pom PUT failed");
        assert_eq!(
            pom_head_status,
            StatusCode::OK,
            "HEAD on the non-eligible .pom sidecar must keep working"
        );
    }

    /// #2624 back-compat: objects stored under the LEGACY flat scheme
    /// (`maven/{path}`) must stay readable after the repo-scoped scheme takes
    /// over new writes — row-anchored artifacts through the storage_key their
    /// row recorded, and row-less sidecars through the attribution-gated flat
    /// fallback (owner inherited from the base artifact row). Nothing is
    /// re-keyed or stranded.
    #[tokio::test]
    async fn test_cloud_legacy_flat_keys_still_served_2624() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query(
            "UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set cloud backend");
        let (user_id, username) = tdh::create_user(&pool).await;
        let (state, mem) = tdh::build_state_with_cloud(pool.clone(), "s3");
        let router =
            tdh::router_with_auth(super::router(), state, tdh::make_auth(user_id, &username));

        // Seed a pre-scheme artifact: bytes at the FLAT key, row recording it.
        let path = "com/example/legacy2624/old/1.0.0/old-1.0.0.jar";
        let flat_key = format!("maven/{path}");
        let jar = bytes::Bytes::from_static(b"legacy-flat-jar-bytes-2624");
        mem.objects
            .lock()
            .unwrap()
            .insert(flat_key.clone(), jar.clone());
        sqlx::query(
            "INSERT INTO artifacts \
             (repository_id, path, name, version, size_bytes, checksum_sha256, \
              content_type, storage_key, uploaded_by) \
             VALUES ($1, $2, 'old', '1.0.0', $3, $4, 'application/java-archive', $5, $6)",
        )
        .bind(repo_id)
        .bind(path)
        .bind(jar.len() as i64)
        // The real digest: the serve verifies the bytes against it (#4989).
        .bind(hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&jar)))
        .bind(&flat_key)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed legacy artifact row");

        // Row-anchored read: served through the row's recorded flat key.
        let (status, body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{path}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, jar);

        // Row-less legacy sidecar at the flat key: the scoped candidate
        // misses, and the flat fallback serves it because attribution
        // inherits the base artifact row's owner (#2504/#2574 rules intact).
        let sha1_flat_key = format!("{flat_key}.sha1");
        let sha1 = bytes::Bytes::from_static(b"cafebabecafebabecafebabecafebabecafebabe");
        mem.objects
            .lock()
            .unwrap()
            .insert(sha1_flat_key, sha1.clone());
        let (status, body) =
            tdh::send(router.clone(), tdh::get(format!("/{repo_key}/{path}.sha1"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, sha1);

        tdh::cleanup(&pool, repo_id, user_id).await;
    }

    /// A companion file stored before every file got its own row is refused
    /// with the main file of its version. The neighbours are the controls: a
    /// deeper release, another version and the metadata stay readable.
    #[tokio::test]
    async fn test_rowless_companion_is_held_with_its_version() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let router = fx.router_with_auth(super::router());
        let repo = fx.repo_info("local", None);
        let mut ids = Vec::new();
        for (path, version) in [
            ("com/example/old/1/old-1.jar", "1"),
            ("com/example/old/2/old-2.jar", "2"),
            ("com/example/old/1/sub/3/sub-3.jar", "3"),
        ] {
            let id = tdh::seed_artifact(
                &fx.state,
                &fx.pool,
                &repo,
                &format!("maven/{path}"),
                path,
                "old",
                version,
                "application/java-archive",
                bytes::Bytes::from_static(b"jar"),
                fx.user_id,
            )
            .await;
            ids.push(id);
        }
        let companions = [
            "com/example/old/1/old-1.pom",
            "com/example/old/1/old-1-sources.jar",
            "com/example/old/1/old-1.pom.sha1",
            "com/example/old/2/old-2.pom",
            "com/example/old/2/old-2.pom.sha1",
            "com/example/old/1/sub/3/sub-3.pom",
            "com/example/old/maven-metadata.xml",
        ];
        for path in companions {
            crate::api::handlers::proxy_helpers::put_artifact_bytes(
                &fx.state,
                &repo,
                &format!("maven/{path}"),
                bytes::Bytes::from_static(b"<companion/>"),
            )
            .await
            .expect("store the companion");
        }

        let mut seen = Vec::new();
        for status in [None, Some("quarantined"), Some("rejected")] {
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = $2, quarantine_source = 'admin' \
                 WHERE id = $1",
            )
            .bind(ids[0])
            .bind(status)
            .execute(&fx.pool)
            .await
            .expect("set the hold");
            let mut answers = Vec::new();
            for path in companions {
                let uri = format!("/{}/{path}", fx.repo_key);
                answers.push(tdh::send(router.clone(), tdh::get(uri)).await.0.as_u16());
            }
            seen.push(answers);
        }
        fx.teardown().await;

        assert_eq!(
            seen,
            [
                [200, 200, 200, 200, 200, 200, 200],
                [409, 409, 409, 200, 200, 200, 200],
                [403, 403, 403, 200, 200, 200, 200],
            ],
            "pom, sources, checksum of the pom, another version and its checksum, \
             a deeper release, metadata"
        );
    }

    /// A SNAPSHOT directory holds many builds. A companion without a row
    /// follows the main file of its own build, whichever build is newer.
    #[tokio::test]
    async fn test_rowless_companion_follows_its_own_snapshot_build() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let router = fx.router_with_auth(super::router());
        let repo = fx.repo_info("local", None);
        let dir = "com/example/snap/1.0-SNAPSHOT";
        let builds = ["20260101.000000-1", "20260102.000000-12"];
        let mut ids = Vec::new();
        for (build, age) in builds.into_iter().zip([2, 1]) {
            let jar = format!("{dir}/snap-1.0-{build}.jar");
            let id = tdh::seed_artifact(
                &fx.state,
                &fx.pool,
                &repo,
                &format!("maven/{jar}"),
                &jar,
                "snap",
                "1.0-SNAPSHOT",
                "application/java-archive",
                bytes::Bytes::from_static(b"jar"),
                fx.user_id,
            )
            .await;
            sqlx::query(
                "UPDATE artifacts SET created_at = NOW() - make_interval(hours => $2) \
                 WHERE id = $1",
            )
            .bind(id)
            .bind(age)
            .execute(&fx.pool)
            .await
            .expect("age the build");
            crate::api::handlers::proxy_helpers::put_artifact_bytes(
                &fx.state,
                &repo,
                &format!("maven/{dir}/snap-1.0-{build}.pom"),
                bytes::Bytes::from_static(b"<project/>"),
            )
            .await
            .expect("store the companion");
            ids.push(id);
        }

        let mut seen = Vec::new();
        for held in [None, Some(ids[0]), Some(ids[1])] {
            sqlx::query(
                "UPDATE artifacts SET quarantine_source = 'admin', \
                    quarantine_status = CASE WHEN id = $2 THEN 'quarantined' END \
                 WHERE repository_id = $1",
            )
            .bind(fx.repo_id)
            .bind(held)
            .execute(&fx.pool)
            .await
            .expect("hold one build");
            let mut answers = Vec::new();
            for build in builds {
                let uri = format!("/{}/{dir}/snap-1.0-{build}.pom", fx.repo_key);
                answers.push(tdh::send(router.clone(), tdh::get(uri)).await.0.as_u16());
            }
            seen.push(answers);
        }
        fx.teardown().await;

        assert_eq!(
            seen,
            [[200, 200], [409, 200], [200, 409]],
            "no hold, the older build held, the newer build held"
        );
    }

    /// #5773: a soft-deleted artifact must stay gone on the hosted native
    /// route.
    ///
    /// The live-row lookup correctly misses a tombstoned artifact, but on a
    /// filesystem backend `flat_key_readable` short-circuits to `true`, so the
    /// legacy flat-key fallback served the bytes the delete kept only for the
    /// trash/restore window. The artifact and its stored checksum sidecar must
    /// answer 404 until the purge, while an object with no catalog row at all
    /// (true pre-catalog data) keeps being served.
    #[tokio::test]
    async fn test_soft_deleted_artifact_stays_404_on_legacy_flat_fallback_5773() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        use sha1::Sha1;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let router = fx.router_with_auth(super::router());

        let path = "com/example/withdrawn/1.0/withdrawn-1.0.jar";
        let jar = bytes::Bytes::from_static(b"withdrawn jar bytes 5773");
        let (status, body) = tdh::send(
            router.clone(),
            tdh::put(format!("/{}/{}", fx.repo_key, path), jar.clone()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "jar PUT failed: {}",
            String::from_utf8_lossy(&body)
        );

        let sidecar_path = format!("{path}.sha1");
        let sidecar = bytes::Bytes::from(format!("{:x}", Sha1::digest(&jar)));
        let (status, body) = tdh::send(
            router.clone(),
            tdh::put(
                format!("/{}/{}", fx.repo_key, sidecar_path),
                sidecar.clone(),
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "sidecar PUT failed: {}",
            String::from_utf8_lossy(&body)
        );

        // Sanity: both are served while the artifact row is live.
        let (status, body) = tdh::send(
            router.clone(),
            tdh::get(format!("/{}/{}", fx.repo_key, path)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, jar);
        let (status, body) = tdh::send(
            router.clone(),
            tdh::get(format!("/{}/{}", fx.repo_key, sidecar_path)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, sidecar);

        // Withdraw it exactly as the artifact delete route does; the bytes stay
        // in storage for the trash/restore window.
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true WHERE repository_id = $1 AND path = $2",
        )
        .bind(fx.repo_id)
        .bind(path)
        .execute(&fx.pool)
        .await
        .expect("soft-delete the artifact");

        let (status, body) = tdh::send(
            router.clone(),
            tdh::get(format!("/{}/{}", fx.repo_key, path)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a withdrawn artifact must not be served by the legacy flat-key fallback; body={}",
            String::from_utf8_lossy(&body)
        );
        let (status, body) = tdh::send(
            router.clone(),
            tdh::get(format!("/{}/{}", fx.repo_key, sidecar_path)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a withdrawn artifact's stored checksum must not be served either; body={}",
            String::from_utf8_lossy(&body)
        );

        // The fallback still serves true pre-catalog data: an object at the flat
        // key with no artifacts row at all.
        let legacy_path = "com/example/precatalog/1.0/precatalog-1.0.jar";
        let legacy = bytes::Bytes::from_static(b"pre-catalog jar bytes 5773");
        fx.state
            .storage_for_repo(&crate::storage::StorageLocation {
                backend: "filesystem".to_string(),
                path: fx.storage_dir.to_string_lossy().into_owned(),
            })
            .expect("storage_for_repo")
            .put(&format!("maven/{legacy_path}"), legacy.clone())
            .await
            .expect("seed a pre-catalog flat-key object");
        let (status, body) = tdh::send(
            router,
            tdh::get(format!("/{}/{}", fx.repo_key, legacy_path)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "pre-catalog flat-key objects must stay readable; body={}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(body, legacy);

        fx.teardown().await;
    }

    /// Direct Maven uploads bypass the generic ArtifactService upload path, so
    /// the Maven handler must explicitly fan out peer sync tasks for each
    /// physical artifact row it creates.
    #[tokio::test]
    async fn test_maven_upload_queues_sync_tasks_per_artifact_path() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::peer_instance_service::{
            PeerInstanceService, RegisterPeerInstanceRequest, ReplicationMode,
        };
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };

        let peer_service = PeerInstanceService::new(fx.pool.clone());
        let peer = peer_service
            .register(RegisterPeerInstanceRequest {
                name: format!("maven-repl-peer-{}", fx.repo_id),
                endpoint_url: "https://peer.example.test".to_string(),
                region: None,
                cache_size_bytes: 1024 * 1024,
                sync_filter: None,
                api_key: "peer-key".to_string(),
            })
            .await
            .expect("register test peer");
        peer_service
            .assign_repository(
                peer.id,
                fx.repo_id,
                true,
                Some(ReplicationMode::Mirror),
                None,
                None,
            )
            .await
            .expect("assign Maven repo to peer");

        let router = fx.router_with_auth(super::router());
        let paths = vec![
            "com/example/repl/demo/1.0.0/demo-1.0.0.pom".to_string(),
            "com/example/repl/demo/1.0.0/demo-1.0.0.jar".to_string(),
        ];
        for path in &paths {
            let body = if path.ends_with(".pom") {
                bytes::Bytes::from_static(
                    br#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.repl</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
</project>"#,
                )
            } else {
                bytes::Bytes::from_static(b"jar")
            };
            let (status, response_body) = tdh::send(
                router.clone(),
                tdh::put(format!("/{}/{}", fx.repo_key, path), body),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CREATED,
                "Maven PUT must create {path}; body={}",
                String::from_utf8_lossy(&response_body)
            );
        }

        let queued: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM sync_tasks st
            JOIN artifacts a ON a.id = st.artifact_id
            WHERE st.peer_instance_id = $1
              AND a.repository_id = $2
              AND a.path = ANY($3)
              AND st.task_type = 'push'
            "#,
        )
        .bind(peer.id)
        .bind(fx.repo_id)
        .bind(&paths)
        .fetch_one(&fx.pool)
        .await
        .expect("count Maven sync tasks");
        assert_eq!(queued, paths.len() as i64);

        let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
            .bind(peer.id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;
    }

    /// HTTP-level regression test for #1444 / #839 (re-test): GET a Maven
    /// SNAPSHOT jar by its `-SNAPSHOT` alias through a virtual repo returns
    /// 200 and the original bytes.
    ///
    /// Setup: hosted Maven repo holds the SNAPSHOT jar at its timestamped
    /// filename (the shape Maven actually deploys). A second virtual Maven
    /// repo has the hosted as its sole member. We hit
    /// `GET /maven/<virtual>/.../<artifact>-<base>-SNAPSHOT.jar`, which
    /// goes through the `serve_artifact` virtual branch and the
    /// `maven_local_fetch_snapshot` alias-resolution fallback.
    #[tokio::test]
    async fn test_virtual_repo_serves_snapshot_jar_by_alias_1444() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use uuid::Uuid;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // -- Build the hosted (local) member: insert repo + JAR row + bytes.
        let (hosted_id, _hosted_key, hosted_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, _username) = tdh::create_user(&pool).await;

        let group_id = "com.example.snapj1444";
        let group_path = "com/example/snapj1444";
        let artifact_id = "snap";
        let version = "1.0.0-SNAPSHOT";
        let snap_ts_value = "1.0.0-20261231.235959-1";

        // Timestamped path is what Maven deploy actually writes.
        let timestamped_path = format!(
            "{}/{}/{}/{}-{}.jar",
            group_path, artifact_id, version, artifact_id, snap_ts_value
        );
        let jar_bytes = bytes::Bytes::from_static(b"snapshot-jar-bytes-for-1444");
        let storage_key = format!("maven/{}", timestamped_path);

        // Put the jar onto the hosted repo's storage.
        let hosted_state = tdh::build_state(pool.clone(), hosted_dir.to_str().unwrap());
        let hosted_storage = hosted_state
            .storage_for_repo(&crate::storage::StorageLocation {
                backend: "filesystem".to_string(),
                path: hosted_dir.to_string_lossy().into_owned(),
            })
            .expect("storage_for_repo");
        hosted_storage
            .put(&storage_key, jar_bytes.clone())
            .await
            .expect("put jar bytes on hosted storage");

        // Insert the artifact row at the timestamped path; this is what
        // `resolve_snapshot_artifact` looks up to map the -SNAPSHOT alias.
        let artifact_id_db = Uuid::new_v4();
        // The real digest: the serve verifies the bytes against it (#4989).
        let sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&jar_bytes));
        sqlx::query(
            r#"
            INSERT INTO artifacts
                (id, repository_id, path, name, version, size_bytes,
                 checksum_sha256, content_type, storage_key, uploaded_by, is_deleted)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, false)
            "#,
        )
        .bind(artifact_id_db)
        .bind(hosted_id)
        .bind(&timestamped_path)
        .bind(artifact_id)
        .bind(version)
        .bind(jar_bytes.len() as i64)
        .bind(&sha256)
        .bind("application/java-archive")
        .bind(&storage_key)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("insert artifact row");

        // Insert artifact_metadata so `resolve_snapshot_artifact`'s join finds
        // groupId+artifactId. The resolver SELECTs from artifact_metadata.
        sqlx::query(
            r#"
            INSERT INTO artifact_metadata (artifact_id, format, metadata)
            VALUES ($1, 'maven', jsonb_build_object(
                'groupId', $2::text, 'artifactId', $3::text, 'version', $4::text,
                'extension', 'jar'
            ))
            "#,
        )
        .bind(artifact_id_db)
        .bind(group_id)
        .bind(artifact_id)
        .bind(version)
        .execute(&pool)
        .await
        .expect("insert artifact_metadata");

        // -- Build the virtual repo with the hosted as its sole member.
        let virtual_id = Uuid::new_v4();
        let virtual_key = format!("v-snapj-1444-{}", virtual_id.simple());
        let virtual_dir = std::env::temp_dir().join(format!("snapj-1444-{}", virtual_id));
        std::fs::create_dir_all(&virtual_dir).expect("create virtual storage dir");
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'virtual'::repository_type, 'maven'::repository_format)",
        )
        .bind(virtual_id)
        .bind(&virtual_key)
        .bind(&virtual_key)
        .bind(&*virtual_dir.to_string_lossy())
        .execute(&pool)
        .await
        .expect("insert virtual repo");
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(hosted_id)
        .execute(&pool)
        .await
        .expect("insert virtual member");
        // #3178: the virtual byte/metadata paths filter members by CALLER using
        // `require_visible`. This fixture is about resolution order, not
        // authorization, so publish the members -- `require_visible`
        // early-returns on a public repo. (Before #3178 the fixture passed
        // with private members because the predicate fell open for any
        // authenticated caller; that fail-open is the bug.) Authorization is
        // covered by `repositories::virtual_member_authz_tests`.
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = ANY($1)")
            .bind(vec![hosted_id])
            .execute(&pool)
            .await
            .expect("publish virtual members");

        // -- Build a state rooted at the hosted storage dir so the
        //    virtual-resolution callback can read the jar bytes back.
        let state = tdh::build_state(pool.clone(), hosted_dir.to_str().unwrap());
        let auth = tdh::make_auth(user_id, "snapj-1444-user");
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let alias_uri = format!(
            "/{}/{}/{}/{}/{}-{}.jar",
            virtual_key, group_path, artifact_id, version, artifact_id, version
        );
        let req = Request::builder()
            .method("GET")
            .uri(&alias_uri)
            .body(Body::empty())
            .expect("build GET alias jar");
        let (status, body) = tdh::send(router, req).await;
        let recorded = poll_download_count(&pool, artifact_id_db, 1).await;

        // -- Cleanup first so a failed assert does not leak DB state.
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, hosted_id, user_id).await;
        let _ = std::fs::remove_dir_all(&hosted_dir);
        let _ = std::fs::remove_dir_all(&virtual_dir);

        assert_eq!(
            status,
            StatusCode::OK,
            "GET SNAPSHOT jar via -SNAPSHOT alias through virtual must return 200 \
             (regression of #1444 / #839). uri={} body={}",
            alias_uri,
            String::from_utf8_lossy(&body[..body.len().min(300)])
        );
        assert_eq!(
            &body[..],
            &jar_bytes[..],
            "virtual-served bytes must match the original jar content"
        );
        assert_eq!(
            recorded, 1,
            "a SNAPSHOT alias served from a hosted virtual member must be counted once"
        );
    }

    /// Poll (bounded, ~2s) until `artifact_id` has at least `expected`
    /// `download_statistics` rows; `record_download` writes asynchronously (#2522).
    async fn poll_download_count(pool: &PgPool, artifact_id: Uuid, expected: i64) -> i64 {
        let mut last = -1;
        for _ in 0..100 {
            last = sqlx::query_scalar(
                "SELECT COUNT(*) FROM download_statistics WHERE artifact_id = $1",
            )
            .bind(artifact_id)
            .fetch_one(pool)
            .await
            .expect("count download_statistics");
            if last >= expected {
                return last;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        last
    }

    /// A release jar served through a virtual repo from its hosted member is
    /// counted exactly once, like the same jar fetched from the hosted repo
    /// directly; a HEAD probe through the virtual is not counted.
    #[tokio::test]
    async fn test_virtual_repo_hosted_member_download_is_recorded() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (hosted_id, _hosted_key, hosted_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (virtual_id, virtual_key, virtual_dir) =
            tdh::create_repo(&pool, "virtual", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;

        let artifact_row_id =
            insert_maven_artifact_row(&pool, hosted_id, user_id, "com.example.vdl", "counted")
                .await;
        let path = "com/example/vdl/counted/1.0.0/counted-1.0.0.jar";
        // The virtual serve verifies the stored bytes against the row (#4323),
        // so the row records the real digest of the seeded `j`.
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $1 WHERE id = $2")
            .bind(crate::services::artifact_service::ArtifactService::calculate_sha256(b"j"))
            .bind(artifact_row_id)
            .execute(&pool)
            .await
            .expect("record the real digest");

        let state = tdh::build_state(pool.clone(), hosted_dir.to_str().unwrap());
        state
            .storage_for_repo(&crate::storage::StorageLocation {
                backend: "filesystem".to_string(),
                path: hosted_dir.to_string_lossy().into_owned(),
            })
            .expect("storage_for_repo")
            .put(&format!("maven/{path}"), bytes::Bytes::from_static(b"j"))
            .await
            .expect("put jar bytes on hosted storage");

        tdh::link_virtual_member(&pool, virtual_id, hosted_id, 1).await;
        tdh::publish_repo(&pool, hosted_id).await;

        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state, auth);
        let request = |method: &str| {
            Request::builder()
                .method(method)
                .uri(format!("/{virtual_key}/{path}"))
                .body(Body::empty())
                .expect("build virtual jar request")
        };

        let (get_status, get_body) = tdh::send(router.clone(), request("GET")).await;
        let after_get = poll_download_count(&pool, artifact_row_id, 1).await;
        let (head_status, _) = tdh::send(router, request("HEAD")).await;
        let after_head = poll_download_count(&pool, artifact_row_id, 2).await;

        tdh::cleanup_member_repo(&pool, hosted_id, &hosted_dir).await;
        tdh::cleanup(&pool, virtual_id, user_id).await;
        let _ = std::fs::remove_dir_all(&virtual_dir);

        assert_eq!(
            get_status,
            StatusCode::OK,
            "virtual GET must serve the hosted jar"
        );
        assert_eq!(&get_body[..], b"j");
        assert_eq!(after_get, 1, "the virtual GET must record one download");
        assert_eq!(head_status, StatusCode::OK);
        assert_eq!(after_head, 1, "a HEAD through the virtual must not record");
    }

    /// #6494: a public virtual whose members are all private answered an
    /// anonymous request 404, so Maven never retried with its credentials.
    /// The anonymous request now gets the 401 challenge a private repository
    /// answers, a signed-in caller without a grant still gets 404
    #[tokio::test]
    async fn public_virtual_over_private_members_challenges_anonymous_6494() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (outsider_id, outsider_name) = tdh::create_user(&pool).await;
        let (hosted_id, hosted_key, hosted_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (virtual_id, virtual_key, virtual_dir) =
            tdh::create_repo(&pool, "virtual", "maven").await;
        tdh::link_virtual_member(&pool, virtual_id, hosted_id, 1).await;
        tdh::publish_repo(&pool, virtual_id).await;
        tdh::grant_repo_access(&pool, hosted_id, user_id).await;
        tdh::grant_repo_access(&pool, virtual_id, user_id).await;

        let state = tdh::build_state(pool.clone(), hosted_dir.to_str().unwrap());
        let hosted = tdh::make_repo_info(hosted_id, &hosted_key, &hosted_dir, "local", None);
        let path = "com/example/anon6494/lib/1.0/lib-1.0.jar";
        tdh::seed_artifact(
            &state,
            &pool,
            &hosted,
            &format!("maven/{path}"),
            path,
            "anon6494",
            "1.0",
            "application/java-archive",
            Bytes::from_static(b"jar6494"),
            user_id,
        )
        .await;
        let uri = format!("/{virtual_key}/{path}");

        let (anon_status, _, anon_headers) = tdh::send_with_headers(
            tdh::router_anon(super::router(), state.clone()),
            tdh::get(uri.clone()),
        )
        .await;
        let anon_challenges: Vec<&str> = anon_headers
            .get_all("www-authenticate")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        let granted = tdh::send(
            tdh::router_with_auth(
                super::router(),
                state.clone(),
                tdh::make_auth(user_id, &username),
            ),
            tdh::get(uri.clone()),
        )
        .await;
        let outsider = tdh::send(
            tdh::router_with_auth(
                super::router(),
                state,
                tdh::make_auth(outsider_id, &outsider_name),
            ),
            tdh::get(uri),
        )
        .await;

        tdh::cleanup_member_repo(&pool, hosted_id, &hosted_dir).await;
        tdh::cleanup(&pool, virtual_id, user_id).await;
        tdh::cleanup_user(&pool, outsider_id).await;
        let _ = std::fs::remove_dir_all(&virtual_dir);

        assert_eq!(
            anon_status,
            StatusCode::UNAUTHORIZED,
            "anonymous gets the challenge"
        );
        assert!(
            anon_challenges.contains(&"Basic realm=\"artifact-keeper\""),
            "the challenge Maven answers with credentials: {anon_challenges:?}"
        );
        assert_eq!(
            granted.0,
            StatusCode::OK,
            "control: a granted user is served"
        );
        assert_eq!(&granted.1[..], b"jar6494");
        assert_eq!(
            outsider.0,
            StatusCode::NOT_FOUND,
            "a signed-in caller without a grant keeps the 404"
        );
    }

    /// #6494: the anonymous challenge of a public virtual over private members,
    /// through `repo_visibility_middleware` in front of the Maven router (the
    /// quota, transfer and upload layers left out). A browser
    /// (Fetch Metadata) gets Bearer only, a package client and the JDK default
    /// Accept (Maven wagon, Ivy, sbt) keep Basic
    #[tokio::test]
    async fn virtual_challenge_through_visibility_middleware_6494() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::api::middleware::auth::{repo_visibility_middleware, RepoVisibilityState};
        use tower::ServiceExt;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let (hosted_id, _, hosted_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (virtual_id, virtual_key, virtual_dir) =
            tdh::create_repo(&pool, "virtual", "maven").await;
        tdh::link_virtual_member(&pool, virtual_id, hosted_id, 1).await;
        tdh::publish_repo(&pool, virtual_id).await;

        let state = tdh::build_state(pool.clone(), hosted_dir.to_str().unwrap());
        let vis_state = RepoVisibilityState {
            auth_service: Arc::new(crate::services::auth_service::AuthService::new(
                pool.clone(),
                Arc::new(state.config.clone()),
            )),
            db: pool.clone(),
            repo_cache: state.repo_cache.clone(),
            repo_miss_cache: state.repo_miss_cache.clone(),
            permission_service: state.permission_service.clone(),
        };
        let app = axum::Router::new()
            .nest("/maven", super::router())
            .with_state(state)
            .layer(axum::middleware::from_fn_with_state(
                vis_state,
                repo_visibility_middleware,
            ));
        let uri = format!("/maven/{virtual_key}/com/example/anon6494/lib/1.0/lib-1.0.jar");
        let challenges = |headers: &[(&str, &str)]| {
            let mut req = axum::http::Request::builder().uri(uri.clone());
            for (name, value) in headers {
                req = req.header(*name, *value);
            }
            let req = req.body(axum::body::Body::empty()).unwrap();
            let app = app.clone();
            async move {
                let resp = app.oneshot(req).await.unwrap();
                let set: Vec<String> = resp
                    .headers()
                    .get_all("www-authenticate")
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(String::from))
                    .collect();
                (resp.status(), set)
            }
        };

        let browser = challenges(&[("sec-fetch-mode", "navigate"), ("accept", "text/html")]).await;
        let plain = challenges(&[]).await;
        let jdk = challenges(&[(
            "accept",
            "text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2",
        )])
        .await;

        tdh::cleanup_member_repo(&pool, hosted_id, &hosted_dir).await;
        tdh::cleanup(&pool, virtual_id, user_id).await;
        let _ = std::fs::remove_dir_all(&virtual_dir);

        let basic = "Basic realm=\"artifact-keeper\"".to_string();
        let bearer = "Bearer realm=\"artifact-keeper\", charset=\"UTF-8\"".to_string();
        assert_eq!(browser.0, StatusCode::UNAUTHORIZED);
        assert_eq!(
            browser.1,
            vec![bearer.clone()],
            "a browser gets Bearer only"
        );
        assert_eq!(plain.0, StatusCode::UNAUTHORIZED);
        assert!(
            plain.1.contains(&basic) && plain.1.contains(&bearer),
            "a package client gets Basic and Bearer: {:?}",
            plain.1
        );
        assert_eq!(
            jdk.1, plain.1,
            "the JDK default Accept is a package client, not a browser"
        );
    }

    /// #4286: every read of a hosted Maven artifact, direct or through a
    /// virtual, must pass that artifact's full download gate (quarantine AND
    /// scan policy).
    ///
    /// Two bypasses, both closed here:
    ///   * the virtual member closure discarded the gated exact-path lookup's
    ///     403 (`if let Ok(..)`) and fell through to the storage-direct fallback,
    ///     which anchored on a newer, scanned `.zip` in the same GAV and served
    ///     the blocked `.jar`'s bytes;
    ///   * a `-SNAPSHOT` alias resolved to its timestamped row and was served
    ///     with no gate at all, on the direct hosted route
    ///     (`serve_artifact`) and through a virtual (`maven_local_fetch_snapshot`).
    ///
    /// POSITIVE CONTROL in the same fixture: every request serves 200 with the
    /// real bytes before the policy exists and again after it is removed.
    #[tokio::test]
    async fn test_hosted_reads_apply_scan_policy_direct_and_virtual_4286() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (hosted_id, hosted_key, hosted_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (virtual_id, virtual_key, virtual_dir) =
            tdh::create_repo(&pool, "virtual", "maven").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(hosted_id)
        .execute(&pool)
        .await
        .expect("attach hosted member");
        // Anonymous probes: publish both so the subject is the gate, not authz.
        tdh::publish_repo(&pool, hosted_id).await;
        tdh::publish_repo(&pool, virtual_id).await;

        let state = tdh::build_state(pool.clone(), hosted_dir.to_str().unwrap());
        let hosted = tdh::make_repo_info(hosted_id, &hosted_key, &hosted_dir, "local", None);
        let jar_path = "com/example/gate4286/lib/1.0/lib-1.0.jar";
        let zip_path = "com/example/gate4286/lib/1.0/lib-1.0.zip";
        let snap_path = "com/example/gate4286/snap/1.0-SNAPSHOT/snap-1.0-20260101.120000-1.jar";
        let snap_alias = "com/example/gate4286/snap/1.0-SNAPSHOT/snap-1.0-SNAPSHOT.jar";
        let mut seeded = Vec::new();
        for (path, version) in [
            (jar_path, "1.0"),
            (zip_path, "1.0"),
            (snap_path, "1.0-SNAPSHOT"),
        ] {
            seeded.push(
                tdh::seed_artifact(
                    &state,
                    &pool,
                    &hosted,
                    &format!("maven/{path}"),
                    path,
                    "gate4286",
                    version,
                    "application/java-archive",
                    Bytes::from(format!("bytes:{path}")),
                    user_id,
                )
                .await,
            );
        }
        // The zip is the newest primary-extension row, so the storage-direct
        // fallback's Gate 2 anchors on it; mark it scanned so it passes.
        sqlx::query(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
             findings_count, started_at, completed_at) \
             VALUES ($1, $2, 'dependency', 'completed', 0, NOW(), NOW())",
        )
        .bind(seeded[1])
        .bind(hosted_id)
        .execute(&pool)
        .await
        .expect("mark the zip scanned");
        let app = tdh::router_anon(super::router(), state);

        // (route, bytes the route must serve when allowed)
        let probes = [
            (format!("/{virtual_key}/{jar_path}"), jar_path),
            (format!("/{hosted_key}/{jar_path}"), jar_path),
            (format!("/{virtual_key}/{snap_alias}"), snap_path),
            (format!("/{hosted_key}/{snap_alias}"), snap_path),
        ];
        let probe = |app: axum::Router| {
            let probes = probes.clone();
            async move {
                let mut out = Vec::new();
                for (route, served) in probes {
                    let (status, body) = tdh::send(app.clone(), tdh::get(route.clone())).await;
                    out.push((route, status, body == format!("bytes:{served}").as_bytes()));
                }
                out
            }
        };

        let before = probe(app.clone()).await;
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'critical', true, false, true)",
        )
        .bind(format!("gate-4286-maven-{hosted_id}"))
        .bind(hosted_id)
        .execute(&pool)
        .await
        .expect("insert block_unscanned policy");
        let blocked = probe(app.clone()).await;
        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(hosted_id)
            .execute(&pool)
            .await;
        let after = probe(app).await;

        // Cleanup before asserting so a failure never leaks DB/storage state.
        let _ = sqlx::query("DELETE FROM scan_results WHERE repository_id = $1")
            .bind(hosted_id)
            .execute(&pool)
            .await;
        tdh::cleanup_member_repo(&pool, hosted_id, &hosted_dir).await;
        tdh::cleanup(&pool, virtual_id, user_id).await;
        let _ = std::fs::remove_dir_all(&virtual_dir);

        for (route, status, matched) in before.iter().chain(after.iter()) {
            assert!(
                *status == StatusCode::OK && *matched,
                "positive control: GET {route} must serve with no scan policy \
                 (HTTP {status}, bytes matched: {matched})"
            );
        }
        for (route, status, _) in &blocked {
            assert_eq!(
                *status,
                StatusCode::FORBIDDEN,
                "#4286: GET {route} must be refused while the hosted repository's scan \
                 policy blocks the artifact"
            );
        }
    }

    /// #4288 item 2: a hosted artifact's checksums (`.sha1`, `.md5`,
    /// `.sha256`, stored sidecar or computed, exact path or `-SNAPSHOT`
    /// alias, direct or through a virtual) get the artifact's own download
    /// gate. While the artifact is quarantined or blocked by a scan policy
    /// every checksum answers 404; before and after, each serves 200 with the
    /// right digest (positive control in the same fixture).
    #[tokio::test]
    async fn test_checksums_of_gated_hosted_artifacts_are_404_4288() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (hosted_id, hosted_key, hosted_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (virtual_id, virtual_key, virtual_dir) =
            tdh::create_repo(&pool, "virtual", "maven").await;
        tdh::link_virtual_member(&pool, virtual_id, hosted_id, 1).await;
        tdh::publish_repo(&pool, hosted_id).await;
        tdh::publish_repo(&pool, virtual_id).await;

        let state = tdh::build_state(pool.clone(), hosted_dir.to_str().unwrap());
        let hosted = tdh::make_repo_info(hosted_id, &hosted_key, &hosted_dir, "local", None);
        let jar_path = "com/example/gate4288/lib/1.0/lib-1.0.jar";
        let snap_path = "com/example/gate4288/snap/1.0-SNAPSHOT/snap-1.0-20260101.120000-1.jar";
        let snap_alias = "com/example/gate4288/snap/1.0-SNAPSHOT/snap-1.0-SNAPSHOT.jar";
        let jar_bytes = Bytes::from_static(b"gate4288-jar");
        let snap_bytes = Bytes::from_static(b"gate4288-snap");
        let jar_id = tdh::seed_artifact_with_checksum(
            &state,
            &pool,
            &hosted,
            &format!("maven/{jar_path}"),
            jar_path,
            "gate4288",
            "1.0",
            "application/java-archive",
            jar_bytes.clone(),
            user_id,
            &compute_checksum(&jar_bytes, ChecksumType::Sha256),
        )
        .await;
        let snap_id = tdh::seed_artifact_with_checksum(
            &state,
            &pool,
            &hosted,
            &format!("maven/{snap_path}"),
            snap_path,
            "gate4288",
            "1.0-SNAPSHOT",
            "application/java-archive",
            snap_bytes.clone(),
            user_id,
            &compute_checksum(&snap_bytes, ChecksumType::Sha256),
        )
        .await;
        // A stored sidecar for the jar, as a deploy writes it: the stored
        // read is a separate branch from the computed one.
        let stored_sha1 = compute_checksum(&jar_bytes, ChecksumType::Sha1);
        crate::api::handlers::proxy_helpers::put_artifact_bytes(
            &state,
            &hosted,
            &format!("maven/{jar_path}.sha1"),
            Bytes::from(stored_sha1.clone()),
        )
        .await
        .expect("store the jar's .sha1 sidecar");
        let app = tdh::router_anon(super::router(), state);

        // (route, digest the route must answer when allowed)
        let probes = vec![
            (
                format!("/{hosted_key}/{jar_path}.sha1"),
                stored_sha1.clone(),
            ),
            (
                format!("/{hosted_key}/{jar_path}.md5"),
                compute_checksum(&jar_bytes, ChecksumType::Md5),
            ),
            (
                format!("/{hosted_key}/{jar_path}.sha256"),
                compute_checksum(&jar_bytes, ChecksumType::Sha256),
            ),
            (
                format!("/{hosted_key}/{snap_alias}.sha1"),
                compute_checksum(&snap_bytes, ChecksumType::Sha1),
            ),
            (
                format!("/{virtual_key}/{jar_path}.sha1"),
                compute_checksum(&jar_bytes, ChecksumType::Sha1),
            ),
            (
                format!("/{virtual_key}/{snap_alias}.md5"),
                compute_checksum(&snap_bytes, ChecksumType::Md5),
            ),
        ];
        let probe = |app: axum::Router| {
            let probes = probes.clone();
            async move {
                let mut out = Vec::new();
                for (route, digest) in probes {
                    let (status, body) = tdh::send(app.clone(), tdh::get(route.clone())).await;
                    out.push((route, status, body == digest.as_bytes()));
                }
                out
            }
        };

        let before = probe(app.clone()).await;
        // A permanent hold (admin or scan-policy quarantine): 409 on the
        // artifact route, so its checksums must not answer either.
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', quarantine_until = NULL \
             WHERE id = ANY($1)",
        )
        .bind(vec![jar_id, snap_id])
        .execute(&pool)
        .await
        .expect("quarantine both artifacts");
        let quarantined = probe(app.clone()).await;
        sqlx::query("UPDATE artifacts SET quarantine_status = 'released' WHERE id = ANY($1)")
            .bind(vec![jar_id, snap_id])
            .execute(&pool)
            .await
            .expect("release both artifacts");
        let released = probe(app.clone()).await;
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'critical', true, false, true)",
        )
        .bind(format!("gate-4288-maven-{hosted_id}"))
        .bind(hosted_id)
        .execute(&pool)
        .await
        .expect("insert block_unscanned policy");
        let blocked = probe(app.clone()).await;
        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(hosted_id)
            .execute(&pool)
            .await;
        let after = probe(app).await;

        tdh::cleanup_member_repo(&pool, hosted_id, &hosted_dir).await;
        tdh::cleanup(&pool, virtual_id, user_id).await;
        let _ = std::fs::remove_dir_all(&virtual_dir);

        for (route, status, matched) in before.iter().chain(released.iter()).chain(after.iter()) {
            assert!(
                *status == StatusCode::OK && *matched,
                "positive control: GET {route} must answer the digest while the artifact \
                 is downloadable (HTTP {status}, digest matched: {matched})"
            );
        }
        for (phase, results) in [
            ("quarantined", &quarantined),
            ("scan-policy blocked", &blocked),
        ] {
            for (route, status, _) in results {
                assert_eq!(
                    *status,
                    StatusCode::NOT_FOUND,
                    "#4288: GET {route} must be 404 while the artifact is {phase}"
                );
            }
        }
    }

    /// #4288 item 2: a database error while resolving a `-SNAPSHOT` alias to
    /// its timestamped row is an error, never "no artifact". `None` would let
    /// a stored sidecar under the alias name (or a later lookup that
    /// succeeds) answer without the artifact's gate.
    ///
    /// The fault is injected on the second statement only: the pool's first
    /// connection serves the exact-path query, and every later acquire must
    /// open a new connection, which `after_connect` refuses.
    #[tokio::test]
    async fn test_checksum_target_snapshot_lookup_error_fails_closed_4288() {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let url = crate::testing::require_db_url().expect("DATABASE_URL");
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, repo_key, repo_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let state = tdh::build_state(pool.clone(), repo_dir.to_str().unwrap());
        let repo = tdh::make_repo_info(repo_id, &repo_key, &repo_dir, "local", None);
        let snap_path = "com/example/gate4288db/snap/1.0-SNAPSHOT/snap-1.0-20260101.120000-1.jar";
        let snap_alias = "com/example/gate4288db/snap/1.0-SNAPSHOT/snap-1.0-SNAPSHOT.jar";
        let bytes = Bytes::from_static(b"gate4288-db-fault");
        tdh::seed_artifact_with_checksum(
            &state,
            &pool,
            &repo,
            &format!("maven/{snap_path}"),
            snap_path,
            "gate4288db",
            "1.0-SNAPSHOT",
            "application/java-archive",
            bytes.clone(),
            user_id,
            &compute_checksum(&bytes, ChecksumType::Sha256),
        )
        .await;

        // Positive control: on a healthy pool the alias resolves to the
        // timestamped row.
        let healthy = resolve_checksum_target(&pool, repo_id, snap_alias).await;
        let resolved_path = healthy
            .as_ref()
            .ok()
            .and_then(|t| t.as_ref())
            .map(|t| t.path.clone());

        let connects = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = connects.clone();
        let faulty = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            // sqlx retries a failed `after_connect` until this runs out, so the
            // injected fault always costs the full timeout. It also has to
            // cover the first real connect on a loaded runner (#5214).
            .acquire_timeout(std::time::Duration::from_secs(5))
            .after_connect(move |_conn, _meta| {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if n == 0 {
                        Ok(())
                    } else {
                        Err(sqlx::Error::Protocol("injected fault (#4288)".into()))
                    }
                })
            })
            .before_acquire(|_conn, _meta| Box::pin(async { Ok(false) }))
            .connect_lazy(&url)
            .expect("lazy pool");
        let faulted = resolve_checksum_target(&faulty, repo_id, snap_alias).await;
        faulty.close().await;

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&repo_dir);

        assert_eq!(
            resolved_path.as_deref(),
            Some(snap_path),
            "positive control: the alias must resolve to the timestamped row"
        );
        assert!(
            connects.load(Ordering::SeqCst) >= 2,
            "the fault must hit the alias lookup, after the exact-path query"
        );
        match faulted {
            Err(resp) => assert!(
                resp.status().is_server_error(),
                "a failed alias lookup must be a server error, got {}",
                resp.status()
            ),
            Ok(target) => panic!(
                "#4288: a failed -SNAPSHOT alias lookup must fail closed, got Ok({:?})",
                target.map(|t| t.path)
            ),
        }
    }

    /// #5871: a hosted artifact carries its SHA-256 as a strong ETag on the
    /// exact path and on the SNAPSHOT alias, and a matching If-None-Match
    /// answers 304 with no body. A blocked artifact stays 403 whatever the
    /// client holds
    #[tokio::test]
    async fn test_hosted_download_etag_and_not_modified_5871() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (hosted_id, hosted_key, hosted_dir) = tdh::create_repo(&pool, "local", "maven").await;
        tdh::publish_repo(&pool, hosted_id).await;
        let state = tdh::build_state(pool.clone(), hosted_dir.to_str().unwrap());
        let hosted = tdh::make_repo_info(hosted_id, &hosted_key, &hosted_dir, "local", None);
        let jar_path = "com/example/etag5871/lib/1.0/lib-1.0.jar";
        let snap_path = "com/example/etag5871/snap/1.0-SNAPSHOT/snap-1.0-20260101.120000-1.jar";
        let snap_alias = "com/example/etag5871/snap/1.0-SNAPSHOT/snap-1.0-SNAPSHOT.jar";
        let mut probes = Vec::new();
        for (path, version, route) in [
            (jar_path, "1.0", jar_path),
            (snap_path, "1.0-SNAPSHOT", snap_alias),
        ] {
            let id = tdh::seed_artifact(
                &state,
                &pool,
                &hosted,
                &format!("maven/{path}"),
                path,
                "etag5871",
                version,
                "application/java-archive",
                Bytes::from(format!("bytes:{path}")),
                user_id,
            )
            .await;
            let sha256: String =
                sqlx::query_scalar("SELECT checksum_sha256 FROM artifacts WHERE id = $1")
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .expect("stored sha256");
            probes.push((format!("/{hosted_key}/{route}"), format!("\"{sha256}\"")));
        }
        let app = tdh::router_anon(super::router(), state);
        let conditional = |route: &str, tag: &str| {
            axum::http::Request::builder()
                .method("GET")
                .uri(route)
                .header(axum::http::header::IF_NONE_MATCH, tag)
                .body(Body::empty())
                .expect("conditional GET")
        };

        let mut observed = Vec::new();
        for (route, etag) in &probes {
            let (plain, _, headers) =
                tdh::send_with_headers(app.clone(), tdh::get(route.clone())).await;
            let served_etag = headers
                .get(axum::http::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let (matched, matched_body, _) =
                tdh::send_with_headers(app.clone(), conditional(route, etag)).await;
            let (other, _, _) =
                tdh::send_with_headers(app.clone(), conditional(route, "\"stale\"")).await;
            observed.push((
                route.clone(),
                etag.clone(),
                plain,
                served_etag,
                matched,
                matched_body,
                other,
            ));
        }
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled) \
             VALUES ($1, $2, 'critical', true, false, true)",
        )
        .bind(format!("etag-5871-maven-{hosted_id}"))
        .bind(hosted_id)
        .execute(&pool)
        .await
        .expect("insert block_unscanned policy");
        let mut blocked = Vec::new();
        for (route, etag) in &probes {
            let (status, _, _) =
                tdh::send_with_headers(app.clone(), conditional(route, etag)).await;
            blocked.push((route.clone(), status));
        }

        let _ = sqlx::query("DELETE FROM scan_policies WHERE repository_id = $1")
            .bind(hosted_id)
            .execute(&pool)
            .await;
        tdh::cleanup_member_repo(&pool, hosted_id, &hosted_dir).await;
        tdh::cleanup_user(&pool, user_id).await;

        for (route, etag, plain, served_etag, matched, matched_body, other) in observed {
            assert_eq!(plain, StatusCode::OK, "GET {route}");
            assert_eq!(
                served_etag.as_deref(),
                Some(etag.as_str()),
                "ETag of {route}"
            );
            assert_eq!(
                matched,
                StatusCode::NOT_MODIFIED,
                "If-None-Match {etag} on {route}"
            );
            assert!(matched_body.is_empty(), "a 304 has no body ({route})");
            assert_eq!(
                other,
                StatusCode::OK,
                "a stale tag gets the bytes ({route})"
            );
        }
        for (route, status) in blocked {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "a blocked artifact must stay 403, never 304 ({route})"
            );
        }
    }

    // -----------------------------------------------------------------------
    // `.meta/prefixes.txt` (repository prefix file)
    // -----------------------------------------------------------------------

    async fn insert_maven_artifact_row(
        pool: &PgPool,
        repo_id: Uuid,
        user_id: Uuid,
        group_id: &str,
        artifact_id: &str,
    ) -> Uuid {
        let group_path = group_id.replace('.', "/");
        let version = "1.0.0";
        let path = format!(
            "{}/{}/{}/{}-{}.jar",
            group_path, artifact_id, version, artifact_id, version
        );
        let artifact_row_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO artifacts
                (id, repository_id, path, name, version, size_bytes,
                 checksum_sha256, content_type, storage_key, uploaded_by, is_deleted)
            VALUES ($1, $2, $3, $4, $5, 1, $6, 'application/java-archive', $7, $8, false)
            "#,
        )
        .bind(artifact_row_id)
        .bind(repo_id)
        .bind(&path)
        .bind(artifact_id)
        .bind(version)
        .bind("deadbeef".repeat(8))
        .bind(format!("maven/{}", path))
        .bind(user_id)
        .execute(pool)
        .await
        .expect("insert artifact row");

        sqlx::query(
            r#"
            INSERT INTO artifact_metadata (artifact_id, format, metadata)
            VALUES ($1, 'maven', jsonb_build_object(
                'groupId', $2::text, 'artifactId', $3::text, 'version', $4::text,
                'extension', 'jar'
            ))
            "#,
        )
        .bind(artifact_row_id)
        .bind(group_id)
        .bind(artifact_id)
        .bind(version)
        .execute(pool)
        .await
        .expect("insert artifact_metadata");

        // `collect_local_group_prefixes` derives prefixes from `artifacts.path`
        // (#3382 round 2), so the catalog row is NOT what makes the groupId
        // appear — it is seeded only so this fixture matches the shape a real
        // `mvn deploy` leaves behind. The promotion regression test in
        // `handlers::promotion` deliberately omits it.
        sqlx::query(
            "INSERT INTO packages (repository_id, name, version, size_bytes) VALUES ($1, $2, $3, 1)",
        )
        .bind(repo_id)
        .bind(format!("{}:{}", group_id, artifact_id))
        .bind(version)
        .execute(pool)
        .await
        .expect("insert packages catalog row");

        artifact_row_id
    }

    #[tokio::test]
    async fn test_local_repo_serves_prefixes_txt() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;

        insert_maven_artifact_row(&pool, repo_id, user_id, "org.acme.prfx1", "widget").await;
        insert_maven_artifact_row(&pool, repo_id, user_id, "com.example.prfx1", "gadget").await;

        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let req = Request::builder()
            .method("GET")
            .uri(format!("/{}/.meta/prefixes.txt", repo_key))
            .body(Body::empty())
            .expect("build GET prefixes.txt");
        let (status, body) = tdh::send(router, req).await;

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            status,
            StatusCode::OK,
            "expected 200 for .meta/prefixes.txt"
        );
        let text = String::from_utf8_lossy(&body);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "## repository-prefixes/2.0");
        assert_eq!(
            lines[1..],
            ["/com/example/prfx1", "/org/acme/prfx1"],
            "expected both groupId prefixes, sorted: {}",
            text
        );
    }

    #[tokio::test]
    async fn test_prefixes_txt_sha1_matches_body_digest() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;

        insert_maven_artifact_row(&pool, repo_id, user_id, "org.acme.prfxsha", "widget").await;

        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let (status, body) = tdh::send(
            router.clone(),
            tdh::get(format!("/{repo_key}/.meta/prefixes.txt")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let expected = super::compute_checksum(&body, super::ChecksumType::Sha1);

        let (status, sha1_body) = tdh::send(
            router,
            tdh::get(format!("/{repo_key}/.meta/prefixes.txt.sha1")),
        )
        .await;

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            status,
            StatusCode::OK,
            "expected 200 for .meta/prefixes.txt.sha1"
        );
        assert_eq!(String::from_utf8_lossy(&sha1_body), expected);
    }

    /// #5668: an uncached GET through a Remote whose upstream cannot be
    /// reached (DNS failure, refused connection) answered
    /// `500 STORAGE_ERROR`; it is a gateway failure, 502.
    #[tokio::test]
    async fn test_remote_unreachable_upstream_is_502_5668() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // Nothing listens on port 1: a transport failure, not an HTTP answer.
        let (remote_id, remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind("http://127.0.0.1:1/maven2")
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote at a dead upstream");
        tdh::publish_repo(&pool, remote_id).await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);

        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!(
                "/{remote_key}/org/apache/commons/commons-collections4/4.4/commons-collections4-4.4.pom"
            )),
        )
        .await;
        tdh::cleanup_member_repo(&pool, remote_id, &dir).await;

        let body = String::from_utf8_lossy(&body);
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert!(!body.contains("STORAGE_ERROR"), "{body}");
    }

    /// #5668: the native `/maven/` route ignored `Range` and answered 200
    /// with the whole body and no `Accept-Ranges`, so a segmented download
    /// stitched every segment from byte 0. A hosted serve now answers 206
    /// with the window, 416 past the end, and advertises `Accept-Ranges`.
    #[tokio::test]
    async fn test_native_route_honours_range_5668() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::{header, StatusCode};

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let router = fx.router_with_auth(super::router());
        let path = "com/acme/range5668/lib/1.0/lib-1.0.jar";
        let jar = bytes::Bytes::from_static(b"0123456789abcdefghij");
        let uri = format!("/{}/{path}", fx.repo_key);
        let (put_status, _) = tdh::send(router.clone(), tdh::put(uri.clone(), jar.clone())).await;
        let ranged = |range: &'static str| {
            let mut req = tdh::get(uri.clone());
            req.headers_mut()
                .insert(header::RANGE, header::HeaderValue::from_static(range));
            req
        };
        let (full_status, full_body, full_headers) =
            tdh::send_with_headers(router.clone(), tdh::get(uri.clone())).await;
        let (part_status, part_body, part_headers) =
            tdh::send_with_headers(router.clone(), ranged("bytes=2-5")).await;
        let (past_status, _, _) = tdh::send_with_headers(router, ranged("bytes=100-")).await;
        fx.teardown().await;

        assert_eq!(put_status, StatusCode::CREATED);
        assert_eq!(full_status, StatusCode::OK);
        assert_eq!(&full_body[..], &jar[..]);
        assert_eq!(
            full_headers
                .get(header::ACCEPT_RANGES)
                .and_then(|v| v.to_str().ok()),
            Some("bytes")
        );
        assert_eq!(part_status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(&part_body[..], b"2345");
        assert_eq!(
            part_headers
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some("bytes 2-5/20")
        );
        assert_eq!(past_status, StatusCode::RANGE_NOT_SATISFIABLE);
    }

    /// #5668: a new hosted repo served a header-only `.meta/prefixes.txt`.
    /// Maven Resolver reads that as an allowlist with nothing on it, kept it
    /// for a day, and refused the SNAPSHOT `maven-metadata.xml` it had just
    /// deployed, so the build number restarted at 1 on every deploy. With no
    /// groupId yet the file is 404 (`no-store`, as is its checksum), and the
    /// first publish makes the next GET serve the real file.
    #[tokio::test]
    async fn test_empty_repo_prefixes_txt_is_404_until_first_publish_5668() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let router = fx.router_with_auth(super::router());
        let get = |leaf: &str| tdh::get(format!("/{}/{leaf}", fx.repo_key));

        let (empty_status, _, empty_headers) =
            tdh::send_with_headers(router.clone(), get(".meta/prefixes.txt")).await;
        let (sha1_status, _) = tdh::send(router.clone(), get(".meta/prefixes.txt.sha1")).await;
        let (put_status, _) = tdh::send(
            router.clone(),
            tdh::put(
                format!(
                    "/{}/com/acme/prfx5668/lib/1.0-SNAPSHOT/lib-1.0-20261101.100000-1.jar",
                    fx.repo_key
                ),
                bytes::Bytes::from_static(b"snapshot jar 5668"),
            ),
        )
        .await;
        let (status, body) = tdh::send(router, get(".meta/prefixes.txt")).await;
        fx.teardown().await;

        assert_eq!(
            empty_status,
            StatusCode::NOT_FOUND,
            "no groupId yet: no file"
        );
        assert_eq!(
            empty_headers
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "the 404 must not be cached past the first publish"
        );
        assert_eq!(sha1_status, StatusCode::NOT_FOUND, "nor its checksum");
        assert_eq!(put_status, StatusCode::CREATED);
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(&body),
            "## repository-prefixes/2.0\n/com/acme/prfx5668\n"
        );
    }

    /// GET `.meta/prefixes.txt` of a virtual repo over one hosted member per
    /// group, each holding a single artifact; `None` without a test database.
    async fn virtual_prefixes(member_groups: &[&str]) -> Option<(StatusCode, String)> {
        use crate::api::handlers::test_db_helpers as tdh;

        let pool = tdh::try_pool().await?;
        let (user_id, username) = tdh::create_user(&pool).await;
        let mut members = Vec::new();
        for group in member_groups {
            let (id, _key, dir) = tdh::create_repo(&pool, "local", "maven").await;
            insert_maven_artifact_row(&pool, id, user_id, group, "lib").await;
            members.push((id, dir));
        }
        let member_ids: Vec<Uuid> = members.iter().map(|(id, _)| *id).collect();

        let virtual_id = Uuid::new_v4();
        let virtual_key = format!("v-prfxv-{}", virtual_id.simple());
        let virtual_dir = std::env::temp_dir().join(format!("prfxv-{}", virtual_id));
        std::fs::create_dir_all(&virtual_dir).expect("create virtual storage dir");
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'virtual'::repository_type, 'maven'::repository_format)",
        )
        .bind(virtual_id)
        .bind(&virtual_key)
        .bind(&virtual_key)
        .bind(&*virtual_dir.to_string_lossy())
        .execute(&pool)
        .await
        .expect("insert virtual repo");

        for (priority, id) in member_ids.iter().enumerate() {
            tdh::link_virtual_member(&pool, virtual_id, *id, priority as i32 + 1).await;
        }

        // `authorize_virtual_members` filters by caller visibility (#3178);
        // publish the members so this fixture stays about merging, not authz.
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = ANY($1)")
            .bind(&member_ids)
            .execute(&pool)
            .await
            .expect("publish virtual members");

        let state = tdh::build_state(pool.clone(), members[0].1.to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);
        let (status, body) = tdh::send(
            router,
            tdh::get(format!("/{}/.meta/prefixes.txt", virtual_key)),
        )
        .await;

        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        for (id, dir) in &members {
            tdh::cleanup_member_repo(&pool, *id, dir).await;
        }
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&virtual_dir);

        Some((status, String::from_utf8_lossy(&body).into_owned()))
    }

    #[tokio::test]
    async fn test_virtual_repo_merges_prefixes_from_members() {
        let Some((status, text)) = virtual_prefixes(&["com.acme.prfxv", "org.acme.prfxv"]).await
        else {
            return;
        };
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            text, "## repository-prefixes/2.0\n/com/acme/prfxv\n/org/acme/prfxv\n",
            "expected merged prefixes from both members, sorted"
        );
    }

    #[tokio::test]
    async fn test_virtual_prefixes_drop_group_nested_across_members() {
        let Some((status, text)) =
            virtual_prefixes(&["org.acme.prfxn", "org.acme.prfxn.sub"]).await
        else {
            return;
        };
        assert_eq!(status, StatusCode::OK);
        assert_eq!(text, "## repository-prefixes/2.0\n/org/acme/prfxn\n");
    }

    // -----------------------------------------------------------------------
    // #3382 review: prefixes.txt correctness (partial union, auth helper,
    // unknown repo_type, raw error leak, caching)
    // -----------------------------------------------------------------------

    /// #3382 round 2: a member body that is not a prefix file at all (an
    /// upstream soft-404 serving HTML with a `200`) must be rejected, not
    /// parsed to zero entries and merged as a CONFIRMED-EMPTY member — that
    /// republishes round-1 finding 2's partial union through a body instead
    /// of a status. `@ unsupported` must abort from ANY line, matching
    /// upstream `PrefixesSource.Parser` (`:102-105`, `:107-112`).
    #[test]
    fn test_parse_member_prefixes_body_requires_magic_and_honours_unsupported() {
        assert_eq!(
            parse_member_prefixes_body("## repository-prefixes/2.0\n/com/foo\n"),
            Some(vec!["/com/foo".to_string()]),
            "a valid 2.0 body must parse"
        );
        assert_eq!(
            parse_member_prefixes_body("# Prefix file generated by Sonatype Nexus\n/org/bar\n"),
            Some(vec!["/org/bar".to_string()]),
            "the legacy Nexus magic is accepted upstream too"
        );
        assert_eq!(
            parse_member_prefixes_body("<html><body>404 Not Found</body></html>\n/com/evil\n"),
            None,
            "a soft-404 body has no magic and must NOT count as an empty prefix set"
        );
        assert_eq!(
            parse_member_prefixes_body(""),
            None,
            "an empty body has no magic"
        );
        assert_eq!(
            parse_member_prefixes_body("@ unsupported\n"),
            None,
            "the marker on line 1 means the member cannot answer"
        );
        assert_eq!(
            parse_member_prefixes_body("## repository-prefixes/2.0\n/com/foo\n@ unsupported\n"),
            None,
            "the marker anywhere in the file aborts, not only on line 1"
        );
    }

    /// #3382 round 2, UPDATED by #3840: pre-#3840 a nested Virtual member
    /// made the union unknowable (the single-level member walk returned the
    /// intermediate virtual row, which owns no artifacts), so the group bailed
    /// with 404 rather than publish a spurious partial allowlist. Member
    /// expansion is now RECURSIVE — the nested virtual contributes its leaf
    /// members, so the union IS complete and the group serves 200 with the
    /// leaf's prefixes merged in. The defensive `RepositoryType::Virtual` bail
    /// arm in `fetch_maven_prefixes_bytes_uncached` stays: it is unreachable
    /// while the walk returns leaves only, and it keeps a future regression
    /// failing closed.
    #[tokio::test]
    async fn test_virtual_prefixes_merges_nested_virtual_member() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (leaf_id, _leaf_key, leaf_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;
        insert_maven_artifact_row(&pool, leaf_id, user_id, "com.acme.prfxnest", "leaf").await;

        // inner virtual -> leaf ; outer virtual -> [leaf-sibling, inner]
        let mut virtual_ids = Vec::new();
        for _ in 0..2 {
            let id = Uuid::new_v4();
            let key = format!("v-prfxnest-{}", id.simple());
            let dir = std::env::temp_dir().join(format!("prfxnest-{}", id));
            std::fs::create_dir_all(&dir).expect("create virtual storage dir");
            sqlx::query(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, is_public) \
                 VALUES ($1, $2, $3, $4, 'virtual'::repository_type, 'maven'::repository_format, true)",
            )
            .bind(id)
            .bind(&key)
            .bind(&key)
            .bind(&*dir.to_string_lossy())
            .execute(&pool)
            .await
            .expect("insert virtual repo");
            virtual_ids.push((id, key, dir));
        }
        let (inner_id, _inner_key, inner_dir) = virtual_ids[0].clone();
        let (outer_id, outer_key, outer_dir) = virtual_ids[1].clone();

        tdh::link_virtual_member(&pool, inner_id, leaf_id, 1).await;
        tdh::link_virtual_member(&pool, outer_id, leaf_id, 1).await;
        tdh::link_virtual_member(&pool, outer_id, inner_id, 2).await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(leaf_id)
            .execute(&pool)
            .await
            .expect("publish leaf member");

        let state = tdh::build_state(pool.clone(), leaf_dir.to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let req = Request::builder()
            .method("GET")
            .uri(format!("/{}/.meta/prefixes.txt", outer_key))
            .body(Body::empty())
            .expect("build GET prefixes.txt");
        let (status, body) = tdh::send(router, req).await;

        for id in [inner_id, outer_id] {
            let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE member_repo_id = $1")
            .bind(inner_id)
            .execute(&pool)
            .await;
        for id in [inner_id, outer_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        tdh::cleanup_member_repo(&pool, leaf_id, &leaf_dir).await;
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&inner_dir);
        let _ = std::fs::remove_dir_all(&outer_dir);

        assert_eq!(
            status,
            StatusCode::OK,
            "recursive member expansion (#3840) makes the union complete: the \
             nested virtual contributes its leaf, so the group must serve the \
             merged prefixes, not bail: {}",
            String::from_utf8_lossy(&body)
        );
        let text = String::from_utf8_lossy(&body);
        let prefix_lines: Vec<&str> = text.lines().filter(|l| l.starts_with('/')).collect();
        assert_eq!(
            prefix_lines,
            ["/com/acme/prfxnest"],
            "the nested leaf's group prefix must appear exactly once (the leaf \
             is a direct member AND reachable through the nested virtual — the \
             walk dedups it): {}",
            text
        );
    }

    /// #3840 companion to the merge test above: there the leaf is ALSO a
    /// direct member, so a single-level walk would still have listed its
    /// prefix. Here a prefix lives ONLY behind the nested virtual, so it can
    /// appear in the union only if the walk really recursed.
    #[tokio::test]
    async fn test_virtual_prefixes_includes_prefix_only_behind_nested_virtual() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (user_id, username) = tdh::create_user(&pool).await;
        // `leaf` sits ONLY behind the inner virtual; `direct` is a direct
        // member of the outer one. A single-level walk lists `direct` alone.
        let (leaf_id, _leaf_key, leaf_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (direct_id, _direct_key, direct_dir) = tdh::create_repo(&pool, "local", "maven").await;
        insert_maven_artifact_row(&pool, leaf_id, user_id, "com.acme.prfxonly.inner", "leaf").await;
        insert_maven_artifact_row(
            &pool,
            direct_id,
            user_id,
            "com.acme.prfxonly.direct",
            "direct",
        )
        .await;

        // inner virtual -> leaf ; outer virtual -> [inner, direct]
        let mut virtual_ids = Vec::new();
        for _ in 0..2 {
            let id = Uuid::new_v4();
            let key = format!("v-prfxonly-{}", id.simple());
            let dir = std::env::temp_dir().join(format!("prfxonly-{}", id));
            std::fs::create_dir_all(&dir).expect("create virtual storage dir");
            sqlx::query(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, is_public) \
                 VALUES ($1, $2, $3, $4, 'virtual'::repository_type, 'maven'::repository_format, true)",
            )
            .bind(id)
            .bind(&key)
            .bind(&key)
            .bind(&*dir.to_string_lossy())
            .execute(&pool)
            .await
            .expect("insert virtual repo");
            virtual_ids.push((id, key, dir));
        }
        let (inner_id, _inner_key, inner_dir) = virtual_ids[0].clone();
        let (outer_id, outer_key, outer_dir) = virtual_ids[1].clone();

        tdh::link_virtual_member(&pool, inner_id, leaf_id, 1).await;
        tdh::link_virtual_member(&pool, outer_id, inner_id, 1).await;
        tdh::link_virtual_member(&pool, outer_id, direct_id, 2).await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = ANY($1)")
            .bind(vec![leaf_id, direct_id])
            .execute(&pool)
            .await
            .expect("publish leaf members");

        let state = tdh::build_state(pool.clone(), leaf_dir.to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let req = Request::builder()
            .method("GET")
            .uri(format!("/{}/.meta/prefixes.txt", outer_key))
            .body(Body::empty())
            .expect("build GET prefixes.txt");
        let (status, body) = tdh::send(router, req).await;

        for id in [inner_id, outer_id] {
            let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE member_repo_id = $1")
            .bind(inner_id)
            .execute(&pool)
            .await;
        for id in [inner_id, outer_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        tdh::cleanup_member_repo(&pool, leaf_id, &leaf_dir).await;
        tdh::cleanup_member_repo(&pool, direct_id, &direct_dir).await;
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&inner_dir);
        let _ = std::fs::remove_dir_all(&outer_dir);

        let text = String::from_utf8_lossy(&body);
        assert_eq!(
            status,
            StatusCode::OK,
            "with recursive member expansion the union is knowable and the \
             group must publish it: {text}"
        );
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "## repository-prefixes/2.0");
        assert_eq!(
            lines[1..],
            ["/com/acme/prfxonly/direct", "/com/acme/prfxonly/inner"],
            "the prefix that lives only behind the nested virtual must be in \
             the union alongside the direct member's: {text}"
        );
    }

    #[test]
    fn test_parse_prefixes_lines_drops_header_and_keeps_paths() {
        let body = "## repository-prefixes/2.0\n# a comment\n\n/com/foo\n/org/bar\n";
        assert_eq!(
            parse_prefixes_lines(body),
            vec!["/com/foo".to_string(), "/org/bar".to_string()]
        );
    }

    #[tokio::test]
    async fn test_remote_prefixes_proxies_upstream_verbatim() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let upstream_body = "## repository-prefixes/2.0\n/com/upstream\n/org/upstream\n";
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r".*\.meta/prefixes\.txt$"))
            .respond_with(ResponseTemplate::new(200).set_body_string(upstream_body))
            .mount(&mock)
            .await;

        let (remote_id, remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");
        let (user_id, username) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, remote_id, user_id).await;

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let (status, body) = tdh::send(
            router,
            tdh::get(format!("/{}/.meta/prefixes.txt", remote_key)),
        )
        .await;

        tdh::cleanup(&pool, remote_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(&body),
            upstream_body,
            "remote prefixes body must be forwarded byte-identically, header included"
        );
    }

    #[tokio::test]
    async fn test_remote_prefixes_upstream_404_is_404() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // No mock mounted: wiremock answers every request 404.
        let mock = wiremock::MockServer::start().await;

        let (remote_id, remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");
        let (user_id, username) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, remote_id, user_id).await;

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let (status, _body) = tdh::send(
            router,
            tdh::get(format!("/{}/.meta/prefixes.txt", remote_key)),
        )
        .await;

        tdh::cleanup(&pool, remote_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_virtual_prefixes_merges_local_and_remote_member() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r".*\.meta/prefixes\.txt$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("## repository-prefixes/2.0\n/org/remote/prfxvr\n"),
            )
            .mount(&mock)
            .await;

        let (_remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &mock.uri()).await;

        let (local_id, _local_key, local_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;
        insert_maven_artifact_row(&pool, local_id, user_id, "com.local.prfxvr", "widget").await;
        tdh::link_virtual_member(&pool, virtual_id, local_id, 1).await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(local_id)
            .execute(&pool)
            .await
            .expect("publish local member");

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), local_dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), local_dir.to_str().unwrap(), proxy);
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let (status, body) = tdh::send(
            router,
            tdh::get(format!("/{}/.meta/prefixes.txt", virtual_key)),
        )
        .await;

        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        for id in [virtual_id, _remote_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        tdh::cleanup(&pool, local_id, user_id).await;
        let _ = std::fs::remove_dir_all(&local_dir);

        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "## repository-prefixes/2.0");
        assert_eq!(
            lines[1..],
            ["/com/local/prfxvr", "/org/remote/prfxvr"],
            "expected merged, sorted prefixes from both the local and remote member: {}",
            text
        );
    }

    #[tokio::test]
    async fn test_virtual_prefixes_when_a_member_has_no_prefixes_file() {
        // #5743: a remote member whose upstream confirms 404 for
        // `.meta/prefixes.txt` publishes no allowlist, so it can hold ANY
        // groupId. Merging the other members alone would publish a file that
        // Maven Resolver reads as authoritative and that denies everything
        // behind this remote ("prefixes file denies" / "appears stale"). The
        // union is unknowable, so the virtual must answer 404 — the same bail
        // an errored member produces — rather than a partial allowlist. (This
        // replaces the pre-#5743 expectation of a 200 built from the local
        // member alone.)
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // No mock mounted: wiremock 404s every request, including this path.
        let mock = wiremock::MockServer::start().await;
        let (_remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &mock.uri()).await;

        let (local_id, _local_key, local_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;
        insert_maven_artifact_row(&pool, local_id, user_id, "com.local.prfxnone", "widget").await;
        tdh::link_virtual_member(&pool, virtual_id, local_id, 1).await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(local_id)
            .execute(&pool)
            .await
            .expect("publish local member");

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), local_dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), local_dir.to_str().unwrap(), proxy);
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let (status, body) = tdh::send(
            router,
            tdh::get(format!("/{}/.meta/prefixes.txt", virtual_key)),
        )
        .await;

        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        for id in [virtual_id, _remote_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        tdh::cleanup(&pool, local_id, user_id).await;
        let _ = std::fs::remove_dir_all(&local_dir);

        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a remote member with no prefix file makes the union unknowable, so \
             the virtual must not publish a partial allowlist: {}",
            String::from_utf8_lossy(&body)
        );
    }

    /// #5668: a virtual whose members all confirmably publish nothing (here
    /// one remote whose upstream has no prefix file) answers 404, not the
    /// header-only file Maven reads as "deny everything".
    #[tokio::test]
    async fn test_virtual_prefixes_empty_union_is_404_5668() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // No mock mounted: wiremock 404s every request, including this path.
        let mock = wiremock::MockServer::start().await;
        let (remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &mock.uri()).await;
        let dir = std::env::temp_dir().join(format!("prfx5668-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);

        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!("/{}/.meta/prefixes.txt", virtual_key)),
        )
        .await;

        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        for id in [virtual_id, remote_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    #[tokio::test]
    async fn test_virtual_prefixes_bails_when_a_member_errors() {
        // An upstream 503 (or timeout) is UNKNOWN, not "publishes nothing" —
        // the virtual must not serve a partial union as an authoritative 200
        // (#3382 review finding 2).
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r".*\.meta/prefixes\.txt$"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&mock)
            .await;

        let (remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &mock.uri()).await;
        let (user_id, username) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, virtual_id, user_id).await;

        let dir = std::env::temp_dir().join(format!("prfx503-{}", virtual_id));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let (status, _body) = tdh::send(
            router,
            tdh::get(format!("/{}/.meta/prefixes.txt", virtual_key)),
        )
        .await;

        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        for id in [virtual_id, remote_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_ne!(
            status,
            StatusCode::OK,
            "an unavailable member must not produce a partial-union 200"
        );
    }

    #[tokio::test]
    async fn test_virtual_checksum_503s_when_a_member_errors_but_404s_on_a_miss() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/com/boom/.*\.sha1$"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"/com/miss/.*\.sha1$"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock)
            .await;

        let (remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &mock.uri()).await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = ANY($1)")
            .bind(vec![remote_id, virtual_id])
            .execute(&pool)
            .await
            .expect("publish repos");

        let dir = std::env::temp_dir().join(format!("csum503-{}", virtual_id));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let get = |p: &str| {
            let state = state.clone();
            let key = virtual_key.clone();
            let p = p.to_string();
            async move {
                download(
                    axum::extract::State(state),
                    axum::Extension(None),
                    axum::extract::Path((key, p)),
                    axum::http::HeaderMap::new(),
                    Default::default(),
                )
                .await
                .unwrap_or_else(|r| r)
                .status()
            }
        };
        let errored = get("com/boom/lib/1.0/lib-1.0.jar.sha1").await;
        let missed = get("com/miss/lib/1.0/lib-1.0.jar.sha1").await;

        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        for id in [virtual_id, remote_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            errored,
            StatusCode::SERVICE_UNAVAILABLE,
            "an erroring member must not read as a miss"
        );
        assert_eq!(missed, StatusCode::NOT_FOUND, "a genuine miss stays 404");
    }

    /// #5504: through the real router, a Virtual whose higher-priority member
    /// misses (404) and whose other member is broken answers the artifact
    /// and its checksum ALIKE. An upstream 5xx makes "not found" unknowable,
    /// so both are a retryable 503 (the `.jar` used to answer the 404 Gradle
    /// caches while its `.sha1` answered 503). A permanent upstream 4xx (S3
    /// answers 403 for a key it does not hold; stale credentials answer 401)
    /// is a miss, so both are 404 (the `.sha1` used to answer 503 forever).
    #[tokio::test]
    async fn test_virtual_artifact_and_checksum_agree_on_member_5xx_vs_4xx_5504() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let paths = [
            "com/acme5504/lib/1.0/lib-1.0.jar",
            "com/acme5504/lib/1.0/lib-1.0.jar.sha1",
        ];
        let mut got = Vec::new();
        for broken in [503u16, 500, 429, 403, 401] {
            let rig = tdh::MissAndBrokenVirtual::new(&pool, "maven", broken).await;
            let dir = std::env::temp_dir().join(format!("mvn5504-{}", rig.virtual_key));
            std::fs::create_dir_all(&dir).expect("create scratch dir");
            let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
            let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
            for path in paths {
                let (status, _) = tdh::send(
                    tdh::router_anon(router(), state.clone()),
                    tdh::get(format!("/{}/{path}", rig.virtual_key)),
                )
                .await;
                got.push((broken, path, status));
            }
            rig.cleanup(&pool).await;
            let _ = std::fs::remove_dir_all(&dir);
        }

        // 429 is the retryable 4xx (rate limiting): unavailable, like a 5xx.
        let want = |broken: u16| {
            if broken >= 500 || broken == 429 {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::NOT_FOUND
            }
        };
        let wrong: Vec<_> = got
            .iter()
            .filter(|(broken, _, status)| *status != want(*broken))
            .collect();
        assert!(
            wrong.is_empty(),
            "member A 404 + member B 5xx must answer 503, + member B 4xx must answer 404, \
             on the artifact and the checksum alike; wrong: {wrong:?}"
        );
    }

    /// An upstream on a raw socket that drops the first `drops` connections
    /// after reading the request, without an answer, and answers `404` to
    /// every later one. Returns its base URL and the count of connections.
    async fn dropping_upstream_6602(
        drops: usize,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let n = count.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 8192];
                let mut read = 0;
                while !buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buf[read..]).await {
                        Ok(0) | Err(_) => break,
                        Ok(got) => read += got,
                    }
                }
                if n >= drops {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .await;
                }
            }
        });
        (format!("http://{addr}/maven2"), accepted)
    }

    /// #6602: member A's upstream drops a connection before answering once
    /// (a pooled keep-alive connection the upstream closed while idle) and
    /// member B misses. The send is retried once, member A then misses too,
    /// so the Virtual answers `404` instead of the `503` of a member that
    /// could not answer. A member that drops every connection, or one whose
    /// port is closed, still could not answer, and the walk stays `503`.
    #[tokio::test]
    async fn test_virtual_retries_a_dropped_member_send_before_503_6602() {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::sync::atomic::Ordering;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let miss = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(404))
            .mount(&miss)
            .await;

        let path = "com/acme6602/lib/1.0/lib-1.0.pom";
        let mut got = Vec::new();
        for (case, drops) in [
            ("dropped once", Some(1)),
            ("always dropped", Some(usize::MAX)),
            ("closed port", None),
        ] {
            let (upstream, accepted) = match drops {
                Some(drops) => {
                    let (url, accepted) = dropping_upstream_6602(drops).await;
                    (url, Some(accepted))
                }
                None => ("http://127.0.0.1:1/maven2".to_string(), None),
            };
            let (virtual_id, virtual_key, dir) = tdh::create_repo(&pool, "virtual", "maven").await;
            tdh::publish_repo(&pool, virtual_id).await;
            let mut ids = vec![virtual_id];
            for (priority, url) in [(0, upstream), (1, format!("{}/maven2", miss.uri()))] {
                let (id, _, _) = tdh::create_repo(&pool, "remote", "maven").await;
                sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                    .bind(url)
                    .bind(id)
                    .execute(&pool)
                    .await
                    .expect("point remote upstream");
                tdh::publish_repo(&pool, id).await;
                tdh::link_virtual_member(&pool, virtual_id, id, priority).await;
                ids.push(id);
            }
            let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
            let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
            let (status, body) = tdh::send(
                tdh::router_anon(router(), state),
                tdh::get(format!("/{virtual_key}/{path}")),
            )
            .await;
            for id in ids {
                let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                    .bind(id)
                    .execute(&pool)
                    .await;
            }
            let _ = std::fs::remove_dir_all(&dir);
            got.push((
                case,
                status,
                accepted.map(|a| a.load(Ordering::SeqCst)),
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }

        assert_eq!(got[0].1, StatusCode::NOT_FOUND, "{got:?}");
        assert_eq!(got[0].2, Some(2), "one retry after the drop: {got:?}");
        assert_eq!(got[1].1, StatusCode::SERVICE_UNAVAILABLE, "{got:?}");
        assert_eq!(got[1].2, Some(2), "one retry, no more: {got:?}");
        assert_eq!(got[2].1, StatusCode::SERVICE_UNAVAILABLE, "{got:?}");
    }

    /// #5504: a walk that answers 503 because a member could not answer
    /// yields to a member's age refusal (451), as a 404 does; any other
    /// answer (a hit, a quarantine block) keeps precedence over it.
    #[test]
    fn age_refusal_wins_over_a_404_or_member_unavailable_503_only_5504() {
        let refusal = || StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS.into_response();
        let answer = |result| match maven_virtual_age_gate_answer(result, Some(refusal())) {
            Ok(resp) | Err(resp) => resp.status(),
        };
        assert_eq!(
            answer(Err(proxy_helpers::member_unavailable_response())),
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
        );
        assert_eq!(
            answer(Err(proxy_helpers::member_miss_response())),
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
        );
        // A 503 without the member-unavailable marker is not the walk's.
        assert_eq!(
            answer(Err(StatusCode::SERVICE_UNAVAILABLE.into_response())),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            answer(Err(StatusCode::CONFLICT.into_response())),
            StatusCode::CONFLICT
        );
        assert_eq!(answer(Ok(StatusCode::OK.into_response())), StatusCode::OK);
        let no_refusal =
            maven_virtual_age_gate_answer(Err(proxy_helpers::member_unavailable_response()), None);
        assert_eq!(
            no_refusal.unwrap_err().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// #5504: a hosted member that HAS the artifact row but whose storage
    /// cannot produce the bytes is a failure, not a miss: the checksum walk
    /// answers 503 rather than a 404 the client caches. The stored SHA-256
    /// needs no storage read and is still served, which pins that the row is
    /// found.
    #[tokio::test]
    async fn test_virtual_checksum_503s_when_a_hosted_member_storage_fails_5504() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let path = "com/hosted5504/lib/1.0/lib-1.0.jar";
        let (local_id, _, local_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (virtual_id, virtual_key, virtual_dir) =
            tdh::create_repo(&pool, "virtual", "maven").await;
        tdh::publish_repo(&pool, local_id).await;
        tdh::publish_repo(&pool, virtual_id).await;
        tdh::link_virtual_member(&pool, virtual_id, local_id, 0).await;
        // The row names a storage key no object exists under: every read of
        // the bytes fails, as on a storage outage.
        sqlx::query(
            "INSERT INTO artifacts \
             (repository_id, path, name, version, size_bytes, checksum_sha256, \
              content_type, storage_key) \
             VALUES ($1, $2, 'lib', '1.0', 3, $3, 'application/java-archive', $4)",
        )
        .bind(local_id)
        .bind(path)
        .bind("ab".repeat(32))
        .bind(format!("maven/{path}.unreadable"))
        .execute(&pool)
        .await
        .expect("seed hosted artifact row");

        let state = tdh::build_state(pool.clone(), virtual_dir.to_str().unwrap());
        let mut got = Vec::new();
        for suffix in ["sha1", "md5", "sha256"] {
            let (status, _) = tdh::send(
                tdh::router_anon(router(), state.clone()),
                tdh::get(format!("/{virtual_key}/{path}.{suffix}")),
            )
            .await;
            got.push((suffix, status));
        }

        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(local_id)
            .execute(&pool)
            .await;
        for id in [virtual_id, local_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        let _ = std::fs::remove_dir_all(&local_dir);
        let _ = std::fs::remove_dir_all(&virtual_dir);

        assert_eq!(
            got,
            vec![
                ("sha1", StatusCode::SERVICE_UNAVAILABLE),
                ("md5", StatusCode::SERVICE_UNAVAILABLE),
                ("sha256", StatusCode::OK),
            ],
            "a hosted member's storage failure must not read as a miss"
        );
    }

    /// #5574: the artifact walk reads a hosted member's storage fault the same
    /// way the checksum walk does (#5504). Through a member whose stored object
    /// cannot be read, `lib-1.0.jar` answers the retryable 503, not the 404 a
    /// build tool caches; once the row is gone the same request is a genuine
    /// miss and answers 404.
    #[tokio::test]
    async fn test_virtual_artifact_503s_when_a_hosted_member_storage_fails_5574() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let path = "com/hosted5574/lib/1.0/lib-1.0.jar";
        let (local_id, _, local_dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (virtual_id, virtual_key, virtual_dir) =
            tdh::create_repo(&pool, "virtual", "maven").await;
        tdh::publish_repo(&pool, local_id).await;
        tdh::publish_repo(&pool, virtual_id).await;
        tdh::link_virtual_member(&pool, virtual_id, local_id, 0).await;
        // The row names a storage key no object exists under: every read of
        // the bytes fails, as on a storage outage.
        sqlx::query(
            "INSERT INTO artifacts \
             (repository_id, path, name, version, size_bytes, checksum_sha256, \
              content_type, storage_key) \
             VALUES ($1, $2, 'lib', '1.0', 3, $3, 'application/java-archive', $4)",
        )
        .bind(local_id)
        .bind(path)
        .bind("ab".repeat(32))
        .bind(format!("maven/{path}.unreadable"))
        .execute(&pool)
        .await
        .expect("seed hosted artifact row");

        let state = tdh::build_state(pool.clone(), virtual_dir.to_str().unwrap());
        let request = || tdh::get(format!("/{virtual_key}/{path}"));
        let (unreadable, _) = tdh::send(tdh::router_anon(router(), state.clone()), request()).await;

        // A missing row is still a miss, not an outage.
        sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(local_id)
            .execute(&pool)
            .await
            .expect("drop hosted artifact row");
        let (missing, _) = tdh::send(tdh::router_anon(router(), state.clone()), request()).await;

        for id in [virtual_id, local_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        let _ = std::fs::remove_dir_all(&local_dir);
        let _ = std::fs::remove_dir_all(&virtual_dir);

        assert_eq!(
            (unreadable, missing),
            (StatusCode::SERVICE_UNAVAILABLE, StatusCode::NOT_FOUND),
            "a hosted member's storage fault must answer 503, a missing row 404"
        );
    }

    #[tokio::test]
    async fn test_virtual_prefixes_bails_on_upstream_unsupported_marker() {
        // `@ unsupported` is RRF's "I can't answer", not "I have nothing" —
        // must bail like any other unknown member, not contribute zero lines
        // (#3382 review finding 2 / item 10).
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r".*\.meta/prefixes\.txt$"))
            .respond_with(ResponseTemplate::new(200).set_body_string("@ unsupported\n"))
            .mount(&mock)
            .await;

        let (remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &mock.uri()).await;
        let (user_id, username) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, virtual_id, user_id).await;

        let dir = std::env::temp_dir().join(format!("prfxunsup-{}", virtual_id));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let auth = tdh::make_auth(user_id, &username);
        let router = tdh::router_with_auth(super::router(), state.clone(), auth);

        let (status, _body) = tdh::send(
            router,
            tdh::get(format!("/{}/.meta/prefixes.txt", virtual_key)),
        )
        .await;

        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        for id in [virtual_id, remote_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_ne!(
            status,
            StatusCode::OK,
            "an `@ unsupported` member must not contribute an empty (i.e. no-op) filter"
        );
    }

    #[tokio::test]
    async fn test_prefixes_unknown_repo_type_is_404() {
        // A `repo_type` `RepositoryType::from_db_str` doesn't recognize must
        // fail closed, not fall through to the hosted generator and answer an
        // authoritative empty allowlist (#3382 review finding 4). The
        // `repository_type` DB enum only has valid values, so this exercises
        // `fetch_maven_prefixes_bytes` directly against a hand-built
        // `RepoInfo` (`resolve_repo_by_key` yields an empty string on a
        // column-read failure per `RepositoryType::from_db_str`'s own docs) —
        // DB-free, since the unrecognized-type arm never touches the pool.
        use crate::api::handlers::test_db_helpers as tdh;

        let repo = tdh::make_repo_info(
            Uuid::new_v4(),
            "bogus-repo-type",
            std::path::Path::new("/tmp"),
            "bogus",
            None,
        );
        let state = tdh::build_state(tdh::lazy_pool(), "/tmp");

        let result = fetch_maven_prefixes_bytes(&state, &repo, None).await;

        let Err(resp) = result else {
            panic!("expected an unrecognized repo_type to fail");
        };
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // -----------------------------------------------------------------------
    // Router registration for the empty-artifact-path fix (#1880)
    // -----------------------------------------------------------------------

    /// Source-level pin for the root-probe routes added in #1880.
    ///
    /// In axum 0.7, `/:repo_key/*path` does NOT match when the path after the
    /// repo key is just a trailing slash.  Without the `/:repo_key` and
    /// `/:repo_key/` routes the framework returns a bare 404, meaning
    /// `GET /maven/<proxy-repo>/` is the only path in the proxy that does not
    /// forward to upstream.  These assertions guard against a future refactor
    /// accidentally removing the new routes.
    ///
    /// A full HTTP-level integration test is omitted because the proxy path
    /// requires a live upstream.  The routing assertions give us a lightweight
    /// regression signal without a network dependency.
    const MAVEN_HANDLER_SRC: &str = include_str!("maven.rs");

    /// #3265 regression: the Maven remote (proxy) download branch is the one
    /// proxying format that never recorded the serve, so a jar pulled through
    /// a maven-central proxy always reported `download_count: 0` in the UI.
    /// Every other format calls the proxy-download recorder (directly, as pypi
    /// and npm do, or via the shared `try_remote_or_virtual_download`); Maven
    /// has its own branch and must record on BOTH exits — the
    /// sha1-sidecar-gated fetch and the plain streaming fetch.
    ///
    /// Asserted BEHAVIORALLY (the recorder moved to a spawned task off the
    /// response path in #3778, so the row lands asynchronously): GET one
    /// release jar whose upstream publishes a sidecar (gated arm) and one
    /// `-SNAPSHOT` jar (the gate structurally skips mutable snapshots, so the
    /// plain streaming arm serves it), then poll for exactly one
    /// `proxy_download_statistics` row per path. The former source-text
    /// assertion pinned the call-site name and could not survive the
    /// recorder's move off the hot path; this pins the outcome instead.
    #[tokio::test]
    async fn test_remote_download_records_proxy_download_on_both_exits() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use wiremock::matchers::{method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The ungated streaming arm is reached only where the sidecar gate
        // structurally does not apply — a `-SNAPSHOT` asset (mutable; a racing
        // re-deploy must not pin a stale sidecar). The gated arm is a release
        // jar whose upstream publishes a valid sidecar.
        const GATED_JAR: &str = "com/example/gated/1.0/gated-1.0.jar";
        const UNGATED_JAR: &str = "com/example/ungated/1.0-SNAPSHOT/ungated-1.0-SNAPSHOT.jar";
        let mock = MockServer::start().await;
        for (jar, with_sidecar) in [(GATED_JAR, true), (UNGATED_JAR, false)] {
            Mock::given(method("GET"))
                .and(wm_path(format!("/{jar}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/java-archive")
                        .set_body_bytes(format!("bytes-{jar}").into_bytes()),
                )
                .mount(&mock)
                .await;
            // GATED_JAR gets a valid sidecar (digest gate engages);
            // UNGATED_JAR is a SNAPSHOT — the gate never applies, so the
            // plain streaming arm serves it.
            let sidecar_body = if with_sidecar {
                hex::encode(sha1::Sha1::digest(format!("bytes-{jar}").into_bytes()))
            } else {
                String::new()
            };
            Mock::given(method("GET"))
                .and(wm_path(format!("/{jar}.sha1")))
                .respond_with(if with_sidecar {
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "text/plain")
                        .set_body_string(sidecar_body)
                } else {
                    ResponseTemplate::new(404)
                })
                .mount(&mock)
                .await;
        }

        let (remote_id, remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");
        tdh::publish_repo(&pool, remote_id).await;

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let ctx = crate::api::middleware::download_telemetry::DownloadContext::default();

        for jar in [GATED_JAR, UNGATED_JAR] {
            let resp = download(
                State(state.clone()),
                Extension(None),
                Path((remote_key.clone(), jar.to_string())),
                axum::http::HeaderMap::new(),
                ctx.clone(),
            )
            .await
            .unwrap_or_else(|e| panic!("GET {remote_key}/{jar} must proxy 200, got {e:?}"));
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .expect("read body");
        }

        // The recording rides a spawned task (#3778) — poll briefly for the
        // two statistics rows to land.
        let mut counts = (0i64, 0i64);
        for _ in 0..100 {
            for (idx, jar) in [GATED_JAR, UNGATED_JAR].into_iter().enumerate() {
                let count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM proxy_download_statistics d \
                     WHERE d.repository_id = $1 AND d.path = $2",
                )
                .bind(remote_id)
                .bind(jar)
                .fetch_one(&pool)
                .await
                .expect("count statistics rows");
                if idx == 0 {
                    counts.0 = count;
                } else {
                    counts.1 = count;
                }
            }
            if counts.0 >= 1 && counts.1 >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let _ = sqlx::query("DELETE FROM proxy_cache_artifacts WHERE repository_id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, remote_id, uuid::Uuid::nil()).await;

        assert_eq!(
            counts,
            (1, 1),
            "each remote download exit must record exactly one proxy download — \
             without it the UI reports 0 downloads for every proxied Maven \
             artifact (#3265)"
        );
    }

    #[test]
    fn root_probe_routes_are_registered() {
        assert!(
            MAVEN_HANDLER_SRC.contains(".route(\"/:repo_key\", get(download_root))"),
            "/:repo_key route missing — GET /maven/<repo>/ will 404 for all \
             repo types instead of proxying to upstream (regression of #1880)"
        );
        assert!(
            MAVEN_HANDLER_SRC.contains(".route(\"/:repo_key/\", get(download_root))"),
            "/:repo_key/ route missing — GET /maven/<repo>/ with trailing slash \
             will 404 for all repo types instead of proxying to upstream \
             (regression of #1880)"
        );
    }

    #[test]
    fn root_probe_handler_uses_root_cache_sentinel() {
        // The download_root handler must cache the upstream root response under
        // the non-empty sentinel path "_root_" rather than "" so that the proxy
        // service's validate_cache_path check does not reject it.  Pin the
        // string so a future edit cannot accidentally swap it for "" or "/".
        assert!(
            MAVEN_HANDLER_SRC.contains("\"_root_\""),
            "download_root must use \"_root_\" as the cache-path sentinel for \
             empty-path upstream fetches; validate_cache_path rejects empty \
             strings and \"\" or \"/\" would both fail that check"
        );
    }

    /// DB-backed behavioral test for `download_root` (#1880): an empty/root
    /// request is forwarded to the upstream root for REMOTE and VIRTUAL repos
    /// (200 from upstream) and returns NotFound for a hosted LOCAL repo. Skips
    /// cleanly without a DATABASE_URL (the `try_pool` convention).
    #[tokio::test]
    async fn test_download_root_forwards_remote_and_virtual_but_404s_local() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // Upstream root index served by wiremock (any GET → the index body).
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("maven-root-index"))
            .mount(&mock)
            .await;

        // Remote member pointed at the mock.
        let (remote_id, remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);

        async fn root_body(resp: axum::response::Response) -> bytes::Bytes {
            axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .expect("read body")
        }

        // REMOTE: GET /maven/<remote>/ → 200 from the upstream root.
        let remote_resp = download_root(
            State(state.clone()),
            Extension(None),
            Path(remote_key.clone()),
        )
        .await
        .expect("remote root must proxy 200");
        assert_eq!(remote_resp.status(), axum::http::StatusCode::OK);
        assert_eq!(&root_body(remote_resp).await[..], b"maven-root-index");

        // VIRTUAL: a virtual repo with the remote as a member forwards the same.
        let (virtual_id, virtual_key, _vdir) = tdh::create_repo(&pool, "virtual", "maven").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(virtual_id)
        .bind(remote_id)
        .execute(&pool)
        .await
        .expect("link remote as virtual member");
        // Private member + anonymous probe: publish it (#3323). The subject
        // here is the virtual forward, not authorization.
        tdh::publish_repo(&pool, remote_id).await;
        let virtual_resp = download_root(
            State(state.clone()),
            Extension(None),
            Path(virtual_key.clone()),
        )
        .await
        .expect("virtual root must proxy 200 from its remote member");
        assert_eq!(virtual_resp.status(), axum::http::StatusCode::OK);
        assert_eq!(&root_body(virtual_resp).await[..], b"maven-root-index");

        // LOCAL: a hosted repo does not forward an empty path → NotFound.
        let (local_id, local_key, _ldir) = tdh::create_repo(&pool, "local", "maven").await;
        let denied = download_root(
            State(state.clone()),
            Extension(None),
            Path(local_key.clone()),
        )
        .await;
        assert!(
            denied.is_err(),
            "local repo root must be NotFound, not forwarded upstream"
        );

        // cleanup (members cascade on repo delete).
        for id in [virtual_id, remote_id, local_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
    }

    // -----------------------------------------------------------------------
    // #3459: proxy-cache TTL of Maven checksum sidecars.
    //
    // A Maven/Gradle client asks for `<artifact>.sha1` after every artifact it
    // downloads. Those requests are served by the checksum branch of
    // `download`, which proxies them through `proxy_fetch_capped_budgeted`.
    // That helper used to synthesize its upstream `Repository` with
    // `RepositoryFormat::Generic`, and `Generic` has no `cache_classifier`
    // arm, so `foo-1.0.pom.sha1` fell to the conservative 5-minute mutable
    // default while the `foo-1.0.pom` it describes was cached for a decade —
    // an upstream round-trip per checksum, forever.
    //
    // These assert the SIDECAR TTL actually written to the cache, not the
    // classifier: `cache_classifier::classify(Maven, "…pom.sha1")` was already
    // Immutable before the fix, so a classifier-level test passes with the bug
    // fully intact.
    // -----------------------------------------------------------------------

    /// Floor for "cached effectively forever". The immutable write TTL is a
    /// decade; anything above a year is unambiguously not the 300s default.
    ///
    /// #3556 moved this and the two sidecar readers below into
    /// [`test_db_helpers`] so the RPM / conda / OCI / generic-download TTL
    /// regressions can assert the same way without re-deriving them (and
    /// without four copies tripping the duplication gate).
    #[cfg(test)]
    const CHECKSUM_IMMUTABLE_FLOOR_SECS: i64 =
        crate::api::handlers::test_db_helpers::IMMUTABLE_TTL_FLOOR_SECS;

    use crate::api::handlers::test_db_helpers::{await_proxy_sidecar, proxy_sidecar_ttl_secs};

    /// #3459. A released coordinate's `.sha1` sidecar must be cached with the
    /// same effectively-infinite lifetime as the coordinate it describes,
    /// through BOTH shapes the report covers: a direct Remote repo and a
    /// Virtual repo resolving to a Remote member (the reporter's topology).
    ///
    /// The `-SNAPSHOT` sidecar is the negative control. It travels the exact
    /// same handler branch, helper and format, but a non-unique SNAPSHOT is
    /// republished in place, so it must STAY on the 5-minute mutable TTL — a
    /// "fix" that stamped every checksum immutable fails here.
    #[tokio::test]
    async fn test_remote_maven_checksum_sidecar_is_cached_immutably_3459() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use wiremock::matchers::{method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        const RELEASE_DIRECT: &str = "com/example/lib/1.0/lib-1.0.pom.sha1";
        const RELEASE_VIRTUAL: &str = "com/example/other/2.0/other-2.0.pom.sha1";
        const SNAPSHOT: &str = "com/example/lib/1.1-SNAPSHOT/lib-1.1-SNAPSHOT.pom.sha1";
        // A released PRIMARY whose upstream carries no `.sha1` sidecar, so the
        // GHSA-qxv7 digest gate does not engage and the download falls to the
        // ungated streaming arm — the third call site that synthesized
        // `Generic`.
        const UNGATED_PRIMARY: &str = "com/example/nosum/3.0/nosum-3.0.jar";
        const SHA1_BODY: &str = "0123456789abcdef0123456789abcdef01234567";

        let mock = MockServer::start().await;
        for p in [RELEASE_DIRECT, RELEASE_VIRTUAL, SNAPSHOT] {
            Mock::given(method("GET"))
                .and(wm_path(format!("/{p}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "text/plain")
                        .set_body_string(SHA1_BODY),
                )
                .mount(&mock)
                .await;
        }
        Mock::given(method("GET"))
            .and(wm_path(format!("/{UNGATED_PRIMARY}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/java-archive")
                    .set_body_bytes(b"jar-bytes-3459".to_vec()),
            )
            .mount(&mock)
            .await;
        // Its sidecar is absent upstream: 404 -> no digest to gate on.
        Mock::given(method("GET"))
            .and(wm_path(format!("/{UNGATED_PRIMARY}.sha1")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock)
            .await;

        let (remote_id, remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");
        tdh::publish_repo(&pool, remote_id).await;

        let (virtual_id, virtual_key, _vdir) = tdh::create_repo(&pool, "virtual", "maven").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(virtual_id)
        .bind(remote_id)
        .execute(&pool)
        .await
        .expect("link remote as virtual member");

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let ctx = crate::api::middleware::download_telemetry::DownloadContext::default();

        async fn get_ok(
            state: &crate::api::SharedState,
            repo_key: &str,
            path: &str,
            ctx: &crate::api::middleware::download_telemetry::DownloadContext,
        ) {
            let resp = download(
                State(state.clone()),
                Extension(None),
                Path((repo_key.to_string(), path.to_string())),
                axum::http::HeaderMap::new(),
                ctx.clone(),
            )
            .await
            .unwrap_or_else(|e| panic!("GET {repo_key}/{path} must proxy 200, got {e:?}"));
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "GET {repo_key}/{path} must proxy 200"
            );
            // Drain the body: the streaming arm tees bytes into the cache as
            // the client consumes them, so dropping the response undrained
            // would leave no sidecar to inspect.
            let _ = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .expect("read body");
        }

        get_ok(&state, &remote_key, RELEASE_DIRECT, &ctx).await;
        get_ok(&state, &remote_key, SNAPSHOT, &ctx).await;
        get_ok(&state, &virtual_key, RELEASE_VIRTUAL, &ctx).await;
        get_ok(&state, &remote_key, UNGATED_PRIMARY, &ctx).await;

        // Every entry is keyed under the repository that actually contacted
        // upstream — the Remote repo itself for the direct requests, and the
        // Remote MEMBER for the virtual one.
        let sidecar =
            |p: &str| dir.join(format!("proxy-cache/{remote_key}/{p}/__cache_meta__.json"));
        let release_direct_sidecar = sidecar(RELEASE_DIRECT);
        let release_virtual_sidecar = sidecar(RELEASE_VIRTUAL);
        let snapshot_sidecar = sidecar(SNAPSHOT);
        let ungated_primary_sidecar = sidecar(UNGATED_PRIMARY);
        for s in [
            &release_direct_sidecar,
            &release_virtual_sidecar,
            &snapshot_sidecar,
            &ungated_primary_sidecar,
        ] {
            await_proxy_sidecar(s).await;
        }
        let release_direct_ttl = proxy_sidecar_ttl_secs(&release_direct_sidecar);
        let release_virtual_ttl = proxy_sidecar_ttl_secs(&release_virtual_sidecar);
        let snapshot_ttl = proxy_sidecar_ttl_secs(&snapshot_sidecar);
        let ungated_primary_ttl = proxy_sidecar_ttl_secs(&ungated_primary_sidecar);

        for id in [virtual_id, remote_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }

        assert!(
            release_direct_ttl >= CHECKSUM_IMMUTABLE_FLOOR_SECS,
            "a released coordinate's `.sha1` must be cached as immutably as the \
             coordinate it describes; got {release_direct_ttl}s — \
             {mutable}s is the #3459 symptom (the checksum branch handing the \
             classifier a `Generic` format)",
            mutable = crate::services::cache_classifier::MUTABLE_DEFAULT_TTL_SECS,
        );
        assert!(
            release_virtual_ttl >= CHECKSUM_IMMUTABLE_FLOOR_SECS,
            "the Virtual -> Remote member arm is a SEPARATE call site and must \
             carry the member's format too; got {release_virtual_ttl}s"
        );
        assert!(
            ungated_primary_ttl >= CHECKSUM_IMMUTABLE_FLOOR_SECS,
            "a released jar whose upstream publishes no `.sha1` takes the ungated \
             streaming arm, which is a THIRD call site and must carry the format \
             too; got {ungated_primary_ttl}s"
        );
        assert!(
            snapshot_ttl <= crate::services::cache_classifier::MUTABLE_DEFAULT_TTL_SECS,
            "a non-unique SNAPSHOT sidecar is republished in place and must stay \
             mutable; got {snapshot_ttl}s — this negative control is what keeps \
             the immutable assertions from passing under a \
             'cache every checksum forever' change"
        );
    }
    /// #3982: a warm Remote-repo GET must not re-resolve the `.sha1` sidecar.
    ///
    /// Before the fix, `serve_artifact` awaited `resolve_maven_sha1_sidecar` —
    /// a full proxy-cache round-trip of its own — before starting the content
    /// fetch on EVERY GET, warm or cold, so each artifact download paid two
    /// sequential storage round-trips (the multiplier that made resolve-heavy
    /// Maven builds ~2x slower on network-attached storage).
    ///
    /// Proof: warm the jar AND its sidecar, then evict ONLY the sidecar's
    /// cache entry. The next jar GET is a warm hit; a handler that still
    /// resolves the sidecar first misses the evicted entry and goes back
    /// upstream for it (visible to wiremock). The fixed handler defers the
    /// digest to cache-commit time, which a warm hit never reaches, so
    /// upstream sees zero further requests.
    #[tokio::test]
    async fn test_remote_warm_hit_does_not_refetch_sha1_sidecar_3982() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use wiremock::matchers::{method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        const JAR: &str = "com/example/lib/1.0/lib-1.0.jar";
        const JAR_BODY: &[u8] = b"jar-bytes-3982";

        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{JAR}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/java-archive")
                    .set_body_bytes(JAR_BODY.to_vec()),
            )
            .mount(&mock)
            .await;
        // A valid sidecar, so the cold GET's digest gate commits the jar.
        let sha1_hex = hex::encode(sha1::Sha1::digest(JAR_BODY));
        Mock::given(method("GET"))
            .and(wm_path(format!("/{JAR}.sha1")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain")
                    .set_body_string(sha1_hex),
            )
            .mount(&mock)
            .await;

        let (remote_id, remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");
        tdh::publish_repo(&pool, remote_id).await;

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let ctx = crate::api::middleware::download_telemetry::DownloadContext::default();

        async fn get_jar(
            state: &crate::api::SharedState,
            repo_key: &str,
            ctx: &crate::api::middleware::download_telemetry::DownloadContext,
        ) {
            let resp = download(
                State(state.clone()),
                Extension(None),
                Path((repo_key.to_string(), JAR.to_string())),
                axum::http::HeaderMap::new(),
                ctx.clone(),
            )
            .await
            .unwrap_or_else(|e| panic!("GET {repo_key}/{JAR} must proxy 200, got {e:?}"));
            assert_eq!(resp.status(), StatusCode::OK, "GET {repo_key}/{JAR}");
            // Drain the body so the streaming tee commits the cache entry.
            let _ = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .expect("read body");
        }

        // Cold GET: populates the jar cache entry and (through the deferred
        // digest gate) the `.sha1` sidecar entry.
        get_jar(&state, &remote_key, &ctx).await;
        tdh::await_proxy_sidecar(&dir.join(format!(
            "proxy-cache/{remote_key}/{JAR}/__cache_meta__.json"
        )))
        .await;
        tdh::await_proxy_sidecar(&dir.join(format!(
            "proxy-cache/{remote_key}/{JAR}.sha1/__cache_meta__.json"
        )))
        .await;

        // Evict ONLY the sidecar's cache entry (content + metadata live under
        // the same `<path>/` prefix), then snapshot the upstream request log.
        std::fs::remove_dir_all(dir.join(format!("proxy-cache/{remote_key}/{JAR}.sha1")))
            .expect("evict sidecar cache entry");
        let requests_before = mock.received_requests().await.map(|r| r.len()).unwrap_or(0);

        // Warm GET: served from the jar's own cache entry.
        get_jar(&state, &remote_key, &ctx).await;

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await;

        let requests_after = mock.received_requests().await.map(|r| r.len()).unwrap_or(0);
        assert_eq!(
            requests_after,
            requests_before,
            "a warm jar GET must not touch upstream at all — the pre-#3982 \
             handler re-resolved the `.sha1` sidecar first, and the evicted \
             sidecar entry forced an upstream refetch ({} new requests)",
            requests_after - requests_before
        );
    }

    /// #5343: Maven Resolver and Gradle probe a jar with `HEAD` before they
    /// download it. A cold `HEAD` of a Remote jar is answered from an upstream
    /// `HEAD`, so the jar leaves the upstream once across HEAD, GET and a warm
    /// GET; before, the HEAD opened a body download whose dropped stream cached
    /// nothing and the GET downloaded the jar again. The HEAD still carries the
    /// `.sha1` checksum header the GET does (#4963).
    #[tokio::test]
    async fn test_remote_cold_head_downloads_the_jar_once_5343() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        const JAR: &str = "com/example/lib/5.3/lib-5.3.jar";
        let jar: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let sha1_hex = hex::encode(sha1::Sha1::digest(&jar));
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{JAR}.sha1")))
            .respond_with(ResponseTemplate::new(200).set_body_string(sha1_hex.clone()))
            .mount(&server)
            .await;
        let uri = format!("/{}/{JAR}", fx.repo_key);
        let head = tdh::assert_cold_head_fetches_body_once(
            fx,
            server,
            super::router,
            true,
            &format!("/{JAR}"),
            &uri,
            &[("content-type", "application/java-archive")],
            &jar,
        )
        .await;
        assert_eq!(
            head.get(MAVEN_CHECKSUM_SHA1_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(sha1_hex.as_str())
        );
    }

    /// #4573: a Remote repository's jar download carries `X-Checksum-SHA1`
    /// once the `.sha1` is cached, so Maven Resolver skips its separate
    /// `.sha1` request. Before, only the hosted route sent it; a proxied jar
    /// carried no checksum header Resolver reads.
    #[tokio::test]
    async fn test_remote_jar_download_carries_cached_sha1_header_4573() {
        check_warm_jar_lookup(true).await;
    }

    #[tokio::test]
    async fn missing_sha1_does_not_add_a_lookup_to_a_warm_jar_get_7051() {
        check_warm_jar_lookup(false).await;
    }

    async fn check_warm_jar_lookup(has_sidecar: bool) {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use wiremock::matchers::{method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        const JAR: &str = "com/example/lib/4.5/lib-4.5.jar";
        const JAR_BODY: &[u8] = b"jar-bytes-4573";

        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{JAR}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/java-archive")
                    .set_body_bytes(JAR_BODY.to_vec()),
            )
            .mount(&mock)
            .await;
        let sha1_hex = hex::encode(sha1::Sha1::digest(JAR_BODY));
        Mock::given(method("GET"))
            .and(wm_path(format!("/{JAR}.sha1")))
            .respond_with(if has_sidecar {
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain")
                    .set_body_string(sha1_hex.clone())
            } else {
                ResponseTemplate::new(404)
            })
            .mount(&mock)
            .await;

        let (remote_id, remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");
        tdh::publish_repo(&pool, remote_id).await;

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let ctx = crate::api::middleware::download_telemetry::DownloadContext::default();

        let get_jar = || async {
            let resp = download(
                State(state.clone()),
                Extension(None),
                Path((remote_key.clone(), JAR.to_string())),
                axum::http::HeaderMap::new(),
                ctx.clone(),
            )
            .await
            .unwrap_or_else(|e| panic!("GET {remote_key}/{JAR} must proxy 200, got {e:?}"));
            assert_eq!(resp.status(), StatusCode::OK);
            let sha1 = resp
                .headers()
                .get("x-checksum-sha1")
                .map(|v| v.to_str().unwrap().to_string());
            let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .expect("read body");
            assert_eq!(&body[..], JAR_BODY);
            sha1
        };

        // Prime the JAR and, when available, the checksum sidecar.
        let _ = get_jar().await;
        tdh::await_proxy_sidecar(&dir.join(format!(
            "proxy-cache/{remote_key}/{JAR}/__cache_meta__.json"
        )))
        .await;
        if has_sidecar {
            tdh::await_proxy_sidecar(&dir.join(format!(
                "proxy-cache/{remote_key}/{JAR}.sha1/__cache_meta__.json"
            )))
            .await;
        }
        let requests_before = mock.received_requests().await.map(|r| r.len()).unwrap_or(0);

        // Only record the warm GET, excluding the cold fill above.
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let warm = {
            let _guard = metrics::set_default_local_recorder(&recorder);
            get_jar().await
        };
        let metrics = recorder.handle().render();
        let lookups: Vec<_> = metrics
            .lines()
            .filter(|line| line.starts_with("ak_proxy_cache_lookups_total{"))
            .collect();
        let requests_after = mock.received_requests().await.map(|r| r.len()).unwrap_or(0);

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await;

        assert_eq!(
            warm.as_deref(),
            has_sidecar.then_some(sha1_hex.as_str()),
            "only a cached sidecar should supply the checksum header"
        );
        assert_eq!(lookups.len(), 1, "unexpected lookup outcomes: {lookups:?}");
        assert!(lookups[0].contains(r#"result="hit""#), "{lookups:?}");
        assert_eq!(lookups[0].split_whitespace().last(), Some("1"));
        assert_eq!(
            requests_after, requests_before,
            "the header is read from the cache, never fetched upstream"
        );
    }

    #[test]
    fn test_maven_checksum_headers_drop_malformed_values_4573() {
        let mut headers = axum::http::HeaderMap::new();
        insert_maven_checksum_headers(
            &mut headers,
            Some("da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            Some("d41d8cd98f00b204e9800998ecf8427e"),
        );
        assert_eq!(
            headers.get("x-checksum-sha1").unwrap(),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            headers.get("x-checksum-md5").unwrap(),
            "d41d8cd98f00b204e9800998ecf8427e"
        );

        let mut headers = axum::http::HeaderMap::new();
        insert_maven_checksum_headers(
            &mut headers,
            // Upper case, wrong length, and a header-splitting attempt.
            Some("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"),
            Some("d41d8cd98f00b204e9800998ecf8427e\r\nx-evil: 1"),
        );
        assert!(headers.is_empty());
        insert_maven_checksum_headers(&mut headers, Some("abc"), None);
        assert!(headers.is_empty());
    }

    #[test]
    fn test_scanned_jvm_archive_response_carries_sha1_and_md5_4573() {
        let bytes = Bytes::from_static(b"scanned-jar-4573");
        let response = scanned_jvm_archive_response(
            "application/java-archive",
            proxy_helpers::ScannedProxyBody {
                bytes: bytes.clone(),
                content_type: None,
                content_encoding: None,
                digest: compute_checksum(&bytes, ChecksumType::Sha256),
            },
        );
        assert_eq!(
            response.headers().get("x-checksum-sha1").unwrap(),
            compute_checksum(&bytes, ChecksumType::Sha1).as_str()
        );
        assert_eq!(
            response.headers().get("x-checksum-md5").unwrap(),
            compute_checksum(&bytes, ChecksumType::Md5).as_str()
        );

        // A content-coded body: the digests would describe the coding.
        let coded = scanned_jvm_archive_response(
            "application/java-archive",
            proxy_helpers::ScannedProxyBody {
                bytes: bytes.clone(),
                content_type: None,
                content_encoding: Some("gzip".to_string()),
                digest: compute_checksum(&bytes, ChecksumType::Sha256),
            },
        );
        assert!(coded.headers().get("x-checksum-sha1").is_none());
        assert!(coded.headers().get("x-checksum-md5").is_none());
    }

    /// #3778: a warm Maven proxy GET must not require synchronous PostgreSQL
    /// I/O for repository metadata. Proof: warm the cache, seed the shared
    /// repo cache exactly as `repo_visibility_middleware` would, then DELETE
    /// the `repositories` row — the warm GET still serves 200 from the proxy
    /// cache, which is only possible if nothing on the hot path re-selected
    /// the row. Before the fix, `resolve_maven_repo` queried
    /// `repositories WHERE key = $1` on every GET and this request 404'd.
    #[tokio::test]
    async fn test_remote_warm_hit_serves_without_repo_row_3778() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use wiremock::matchers::{method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        const JAR: &str = "com/example/lib/2.0/lib-2.0.jar";
        const JAR_BODY: &[u8] = b"jar-bytes-3778";

        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{JAR}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/java-archive")
                    .set_body_bytes(JAR_BODY.to_vec()),
            )
            .mount(&mock)
            .await;
        // No `.sha1` upstream (404): the ungated streaming arm.
        Mock::given(method("GET"))
            .and(wm_path(format!("/{JAR}.sha1")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock)
            .await;

        let (remote_id, remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        let upstream_url = mock.uri();
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(&upstream_url)
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");
        tdh::publish_repo(&pool, remote_id).await;

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let ctx = crate::api::middleware::download_telemetry::DownloadContext::default();

        // Cold GET through the DB-resolving path: warms the proxy cache.
        let resp = download(
            State(state.clone()),
            Extension(None),
            Path((remote_key.clone(), JAR.to_string())),
            axum::http::HeaderMap::new(),
            ctx.clone(),
        )
        .await
        .unwrap_or_else(|e| panic!("cold GET must proxy 200, got {e:?}"));
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("read body");
        tdh::await_proxy_sidecar(&dir.join(format!(
            "proxy-cache/{remote_key}/{JAR}/__cache_meta__.json"
        )))
        .await;
        // Seed the shared repo cache as the middleware would (enforcement
        // defaults OFF, so nothing downstream of resolution reaches the DB
        // either), then remove the row entirely: any synchronous
        // `repositories` read on the warm path now fails or 404s.
        let mut entry = cached_maven_repo_entry(remote_id, "maven");
        entry.upstream_url = Some(upstream_url.clone());
        entry.storage_path = dir.to_string_lossy().into_owned();
        entry.promotion_only = false;
        entry.age_gate_enabled = false;
        entry.age_gate_min_age_days = 7;
        entry.age_gate_mode = "upstream_publish_time".to_string();
        entry.curation_enabled = false;
        entry.curation_default_action = "allow".to_string();
        state
            .repo_cache
            .write()
            .await
            .insert(remote_key.clone(), (entry, std::time::Instant::now()));

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await;

        let resp = download(
            State(state.clone()),
            Extension(None),
            Path((remote_key.clone(), JAR.to_string())),
            axum::http::HeaderMap::new(),
            ctx.clone(),
        )
        .await
        .expect("a warm proxy hit must serve with the repositories row gone");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "warm hit must serve from cache + repo cache alone (#3778)"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("read warm body");
        assert_eq!(
            body.as_ref(),
            JAR_BODY,
            "the warm hit must serve the cached bytes"
        );

        let _ = sqlx::query("DELETE FROM proxy_cache_artifacts WHERE repository_id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await;
    }

    /// #3211: `download_root` forwards the upstream root body VERBATIM, so it
    /// must re-declare the upstream `Content-Encoding` (RFC 9110 §8.4 — the
    /// header describes the coding of the bytes as transferred) and its
    /// `Content-Length` must describe the coded bytes actually sent
    /// (RFC 9110 §8.6). Before the fix the handler copied `Content-Type` and
    /// recomputed `Content-Length` from the coded bytes but dropped the
    /// coding, so clients stored a compressed document as if it were plain.
    ///
    /// Uses a NON-gzip coding (deflate) so a handler hardcoding `"gzip"`
    /// cannot pass, and an uncoded upstream in the SAME fixture so hardcoding
    /// `"deflate"` cannot pass either (the control must carry no
    /// `Content-Encoding` at all). Covers BOTH arms that had the bug: the
    /// Remote repo arm and the Virtual-member arm.
    #[tokio::test]
    async fn test_download_root_forwards_upstream_content_encoding_verbatim() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (plain, coded) = tdh::coded_fixture("deflate", b"maven-root-index-3211 ");

        // Coded upstream: root index served deflate-coded, coding declared.
        let coded_mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/html")
                    .insert_header("content-encoding", "deflate")
                    .set_body_bytes(coded.clone()),
            )
            .mount(&coded_mock)
            .await;

        // Positive control in the same fixture: same document, no coding.
        let plain_mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/html")
                    .set_body_bytes(plain.clone()),
            )
            .mount(&plain_mock)
            .await;

        let (coded_id, coded_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        let (plain_id, plain_key, _pdir) = tdh::create_repo(&pool, "remote", "maven").await;
        for (id, uri) in [(coded_id, coded_mock.uri()), (plain_id, plain_mock.uri())] {
            sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                .bind(uri)
                .bind(id)
                .execute(&pool)
                .await
                .expect("point remote upstream at mock");
        }

        // Virtual repo whose only member is the coded remote — the second arm
        // of `download_root` that dropped the coding.
        let (virtual_id, virtual_key, _vdir) = tdh::create_repo(&pool, "virtual", "maven").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(virtual_id)
        .bind(coded_id)
        .execute(&pool)
        .await
        .expect("link coded remote as virtual member");
        // Private member + anonymous probe: publish it (#3323). The subject
        // here is the virtual forward, not authorization.
        tdh::publish_repo(&pool, coded_id).await;

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);

        async fn probe(
            state: crate::api::SharedState,
            key: &str,
        ) -> (Option<String>, Option<String>, bytes::Bytes) {
            let resp = download_root(State(state), Extension(None), Path(key.to_string()))
                .await
                .expect("root probe must proxy 200");
            assert_eq!(resp.status(), axum::http::StatusCode::OK);
            // Fully qualified (not the handler-module import) so this test
            // compiles unchanged against the pre-fix production code.
            let enc = resp
                .headers()
                .get(axum::http::header::CONTENT_ENCODING)
                .map(|v| v.to_str().unwrap().to_string());
            let len = resp
                .headers()
                .get(CONTENT_LENGTH)
                .map(|v| v.to_str().unwrap().to_string());
            let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .expect("read body");
            (enc, len, body)
        }

        // REMOTE arm, coded upstream: the UPSTREAM's coding is declared, the
        // bytes are the coded bytes untouched, and Content-Length describes
        // those coded bytes (§8.6).
        let (enc, len, body) = probe(state.clone(), &coded_key).await;
        assert_eq!(
            enc.as_deref(),
            Some("deflate"),
            "remote root must re-declare the upstream Content-Encoding (#3211)"
        );
        assert_eq!(len.as_deref(), Some(coded.len().to_string().as_str()));
        assert_eq!(
            &body[..],
            &coded[..],
            "coded bytes must pass through verbatim"
        );
        assert_eq!(
            tdh::inflate_deflate(&body),
            plain,
            "client must be able to decode the body with the declared coding"
        );

        // VIRTUAL arm, coded member: identical contract.
        let (enc, len, body) = probe(state.clone(), &virtual_key).await;
        assert_eq!(
            enc.as_deref(),
            Some("deflate"),
            "virtual root must re-declare the member upstream's Content-Encoding (#3211)"
        );
        assert_eq!(len.as_deref(), Some(coded.len().to_string().as_str()));
        assert_eq!(&body[..], &coded[..]);
        assert_eq!(tdh::inflate_deflate(&body), plain);

        // CONTROL, uncoded upstream: byte-identical body, NO spurious coding.
        let (enc, len, body) = probe(state.clone(), &plain_key).await;
        assert_eq!(
            enc, None,
            "an uncoded upstream must not grow a Content-Encoding header"
        );
        assert_eq!(len.as_deref(), Some(plain.len().to_string().as_str()));
        assert_eq!(
            &body[..],
            &plain[..],
            "uncoded body must be forwarded byte-identically"
        );

        // cleanup (members cascade on repo delete).
        for id in [virtual_id, coded_id, plain_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
    }

    // ── Coverage for fetch_maven_metadata_bytes (the centralized resolver) ──
    //
    // These DB-backed tests drive the `download` handler through the actual
    // axum extractors so they exercise `fetch_maven_metadata_bytes` for every
    // repo type. They guard the load-bearing invariant of the refactor:
    //
    //   the `.sha1`/`.sha256` served for `maven-metadata.xml` must equal the
    //   checksum of the metadata XML bytes that the SAME URL serves.
    //
    // Before #1922 the checksum path and the metadata path diverged (the
    // checksum was computed from a stored sidecar, the body was generated /
    // merged dynamically), so a virtual or merged repo could serve a `.sha1`
    // that did not match its own `maven-metadata.xml`. Centralizing both on
    // `fetch_maven_metadata_bytes` closes that gap; these tests pin it shut.
    //
    // All skip cleanly when `DATABASE_URL` is unset (the `try_pool`
    // convention). The CI coverage job (`cargo llvm-cov --lib` with a seeded
    // Postgres) runs them, so the resolver's new lines are instrumented.

    /// Insert an `artifacts` + `artifact_metadata` row so a hosted repo's
    /// `generate_metadata_for_artifact` query (and any version-sort) finds the
    /// version under `group_id`/`artifact_id`.
    async fn seed_maven_version(
        pool: &PgPool,
        repo_id: uuid::Uuid,
        user_id: uuid::Uuid,
        group_id: &str,
        artifact_id: &str,
        version: &str,
    ) {
        let aid = uuid::Uuid::new_v4();
        let path = format!(
            "{}/{}/{}/{}-{}.jar",
            group_id.replace('.', "/"),
            artifact_id,
            version,
            artifact_id,
            version
        );
        sqlx::query(
            r#"
            INSERT INTO artifacts
                (id, repository_id, path, name, version, size_bytes,
                 checksum_sha256, content_type, storage_key, uploaded_by, is_deleted)
            VALUES ($1, $2, $3, $4, $5, 1, $6, 'application/java-archive', $7, $8, false)
            "#,
        )
        .bind(aid)
        .bind(repo_id)
        .bind(&path)
        .bind(artifact_id)
        .bind(version)
        .bind("ab".repeat(32))
        .bind(format!("maven/{}", path))
        .bind(user_id)
        .execute(pool)
        .await
        .expect("seed artifact row");

        sqlx::query(
            r#"
            INSERT INTO artifact_metadata (artifact_id, format, metadata)
            VALUES ($1, 'maven', jsonb_build_object(
                'groupId', $2::text, 'artifactId', $3::text,
                'version', $4::text, 'extension', 'jar'
            ))
            "#,
        )
        .bind(aid)
        .bind(group_id)
        .bind(artifact_id)
        .bind(version)
        .execute(pool)
        .await
        .expect("seed artifact_metadata row");
    }

    /// Drive `download` for `<repo_key>/<meta_path>` and its `.<ext>` checksum
    /// sibling, returning `(metadata_bytes, served_checksum_string)`.
    async fn served_metadata_and_checksum(
        state: &SharedState,
        auth: &AuthExtension,
        repo_key: &str,
        meta_path: &str,
        ext: &str,
    ) -> (bytes::Bytes, String) {
        use axum::extract::{Path, State};
        use axum::Extension;

        let meta_resp = download(
            State(state.clone()),
            Extension(Some(auth.clone())),
            Path((repo_key.to_string(), meta_path.to_string())),
            axum::http::HeaderMap::new(),
            Default::default(),
        )
        .await
        .expect("metadata download must succeed");
        assert_eq!(
            meta_resp.status(),
            axum::http::StatusCode::OK,
            "metadata GET must be 200"
        );
        let meta_bytes = axum::body::to_bytes(meta_resp.into_body(), 1 << 20)
            .await
            .expect("read metadata body");

        let csum_resp = download(
            State(state.clone()),
            Extension(Some(auth.clone())),
            Path((repo_key.to_string(), format!("{}.{}", meta_path, ext))),
            axum::http::HeaderMap::new(),
            Default::default(),
        )
        .await
        .expect("checksum download must succeed");
        assert_eq!(
            csum_resp.status(),
            axum::http::StatusCode::OK,
            "checksum GET must be 200"
        );
        let csum_bytes = axum::body::to_bytes(csum_resp.into_body(), 1 << 20)
            .await
            .expect("read checksum body");
        let csum = String::from_utf8(csum_bytes.to_vec()).expect("checksum is utf-8");
        (meta_bytes, csum.trim().to_string())
    }

    /// LOCAL repo: the served `.sha1`/`.sha256` for `maven-metadata.xml` must
    /// equal the checksum of the served (dynamically-generated) metadata bytes.
    #[tokio::test]
    async fn test_resolver_local_metadata_checksum_matches_body_1922() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;

        let group_id = "com.example.cov1922local";
        let artifact_id = "lib";
        seed_maven_version(&pool, repo_id, user_id, group_id, artifact_id, "1.0.0").await;
        seed_maven_version(&pool, repo_id, user_id, group_id, artifact_id, "1.1.0").await;

        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);
        let meta_path = format!(
            "{}/{}/maven-metadata.xml",
            group_id.replace('.', "/"),
            artifact_id
        );

        let (sha1_body, sha1) =
            served_metadata_and_checksum(&state, &auth, &repo_key, &meta_path, "sha1").await;
        let (sha256_body, sha256) =
            served_metadata_and_checksum(&state, &auth, &repo_key, &meta_path, "sha256").await;

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        // The generated metadata must actually carry the versions we seeded.
        let body_str = String::from_utf8_lossy(&sha1_body);
        assert!(
            body_str.contains("1.0.0") && body_str.contains("1.1.0"),
            "local metadata must list seeded versions; got: {}",
            body_str
        );
        assert_eq!(
            sha1,
            compute_checksum(&sha1_body, ChecksumType::Sha1),
            "local .sha1 must equal sha1 of the served metadata body (#1922)"
        );
        assert_eq!(
            sha256,
            compute_checksum(&sha256_body, ChecksumType::Sha256),
            "local .sha256 must equal sha256 of the served metadata body (#1922)"
        );
    }

    /// VIRTUAL repo over two LOCAL members: the served checksum must match the
    /// MERGED metadata body. This is the case the refactor most directly fixes
    /// — the merged body is generated on the fly, so a stored sidecar could
    /// never have matched it.
    #[tokio::test]
    async fn test_resolver_virtual_merged_metadata_checksum_matches_body_1922() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (member_a, _ka, dir_a) = tdh::create_repo(&pool, "local", "maven").await;
        let (member_b, _kb, dir_b) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;

        let group_id = "com.example.cov1922virt";
        let artifact_id = "lib";
        // Each member carries a DISJOINT version so the merge is observable.
        seed_maven_version(&pool, member_a, user_id, group_id, artifact_id, "1.0.0").await;
        seed_maven_version(&pool, member_b, user_id, group_id, artifact_id, "2.0.0").await;

        // Virtual repo with both locals as members.
        let virtual_id = uuid::Uuid::new_v4();
        let virtual_key = format!("v-cov1922-{}", virtual_id.simple());
        let virtual_dir = std::env::temp_dir().join(format!("cov1922-virt-{}", virtual_id));
        std::fs::create_dir_all(&virtual_dir).expect("create virtual dir");
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'virtual'::repository_type, 'maven'::repository_format)",
        )
        .bind(virtual_id)
        .bind(&virtual_key)
        .bind(&virtual_key)
        .bind(&*virtual_dir.to_string_lossy())
        .execute(&pool)
        .await
        .expect("insert virtual repo");
        for (i, m) in [member_a, member_b].iter().enumerate() {
            sqlx::query(
                "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
                 VALUES ($1, $2, $3)",
            )
            .bind(virtual_id)
            .bind(m)
            .bind(i as i32)
            .execute(&pool)
            .await
            .expect("insert virtual member");
            // #3178: the virtual byte/metadata paths filter members by CALLER using
            // `require_visible`. This fixture is about resolution order, not
            // authorization, so publish the members -- `require_visible`
            // early-returns on a public repo. (Before #3178 the fixture passed
            // with private members because the predicate fell open for any
            // authenticated caller; that fail-open is the bug.) Authorization is
            // covered by `repositories::virtual_member_authz_tests`.
            sqlx::query("UPDATE repositories SET is_public = true WHERE id = ANY($1)")
                .bind(vec![member_a, member_b])
                .execute(&pool)
                .await
                .expect("publish virtual members");
        }

        let state = tdh::build_state(pool.clone(), dir_a.to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);
        let meta_path = format!(
            "{}/{}/maven-metadata.xml",
            group_id.replace('.', "/"),
            artifact_id
        );

        let (sha1_body, sha1) =
            served_metadata_and_checksum(&state, &auth, &virtual_key, &meta_path, "sha1").await;
        let (sha256_body, sha256) =
            served_metadata_and_checksum(&state, &auth, &virtual_key, &meta_path, "sha256").await;

        // cleanup (members cascade; explicit deletes for the extras).
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, member_a, user_id).await;
        tdh::cleanup(&pool, member_b, user_id).await;
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = std::fs::remove_dir_all(&virtual_dir);

        // The merged body must contain BOTH members' versions — proving the
        // merge path (not a single-member shortcut) produced these bytes.
        let body_str = String::from_utf8_lossy(&sha1_body);
        assert!(
            body_str.contains("1.0.0") && body_str.contains("2.0.0"),
            "virtual metadata must merge both members' versions; got: {}",
            body_str
        );
        assert_eq!(
            sha1,
            compute_checksum(&sha1_body, ChecksumType::Sha1),
            "virtual .sha1 must equal sha1 of the merged metadata body (#1922)"
        );
        assert_eq!(
            sha256,
            compute_checksum(&sha256_body, ChecksumType::Sha256),
            "virtual .sha256 must equal sha256 of the merged metadata body (#1922)"
        );
    }

    /// REMOTE repo: the served checksum must match the upstream metadata body
    /// the resolver proxied (the resolver computes the checksum from the same
    /// bytes it serves, so an upstream that ships a mismatched `.sha1` no
    /// longer leaks through). Uses a wiremock upstream — no real egress.
    #[tokio::test]
    async fn test_resolver_remote_metadata_checksum_matches_body_1922() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let group_id = "com.example.cov1922remote";
        let artifact_id = "lib";
        let meta_path = format!(
            "{}/{}/maven-metadata.xml",
            group_id.replace('.', "/"),
            artifact_id
        );
        // The upstream serves a real metadata document for the .xml request.
        let upstream_meta = generate_metadata_xml(
            group_id,
            artifact_id,
            &["1.0.0".to_string(), "1.1.0".to_string()],
            "1.1.0",
            Some("1.1.0"),
            "20240101000000",
        );

        let mock = MockServer::start().await;
        // Upstream deliberately serves a WRONG sidecar `.sha1` to prove the
        // resolver recomputes from the body rather than forwarding it.
        Mock::given(method("GET"))
            .and(path_regex(r".*maven-metadata\.xml\.sha1$"))
            .respond_with(ResponseTemplate::new(200).set_body_string("0000bogussha1value0000"))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r".*maven-metadata\.xml$"))
            .respond_with(ResponseTemplate::new(200).set_body_string(upstream_meta.clone()))
            .mount(&mock)
            .await;

        let (remote_id, remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");
        let (user_id, username) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, remote_id, user_id).await;

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let auth = tdh::make_auth(user_id, &username);

        let (sha1_body, sha1) =
            served_metadata_and_checksum(&state, &auth, &remote_key, &meta_path, "sha1").await;

        tdh::cleanup(&pool, remote_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            String::from_utf8_lossy(&sha1_body),
            upstream_meta,
            "remote metadata body must be the proxied upstream document"
        );
        assert_eq!(
            sha1,
            compute_checksum(&sha1_body, ChecksumType::Sha1),
            "remote .sha1 must be recomputed from the served body, NOT the \
             upstream's (bogus) sidecar (#1922)"
        );
        assert_ne!(
            sha1, "0000bogussha1value0000",
            "resolver must not forward the upstream's mismatched sidecar"
        );
    }

    /// Drive the real `upload` (PUT) handler for `<repo_key>/<path>`, asserting
    /// a 201. Mirrors what a Maven client does when it deploys an object
    /// (metadata body or a `.sha1`/`.md5` sidecar) to a hosted repo.
    async fn put_object(
        state: &SharedState,
        auth: &AuthExtension,
        repo_key: &str,
        path: &str,
        body: &[u8],
    ) {
        use axum::extract::{Path, State};
        use axum::Extension;

        let resp = upload(
            State(state.clone()),
            Extension(Some(auth.clone())),
            Path((repo_key.to_string(), path.to_string())),
            axum::http::HeaderMap::new(),
            axum::body::Body::from(body.to_vec()),
        )
        .await
        .expect("upload must succeed");
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::CREATED,
            "PUT {} must be 201",
            path
        );
    }

    /// HOSTED repo, reporter's exact shape (#2183): a Maven client `mvn deploy`
    /// PUTs a SNAPSHOT `maven-metadata.xml` AND a `maven-metadata.xml.sha1`
    /// (and `.md5`) sidecar whose stored bytes DELIBERATELY DO NOT MATCH the
    /// XML. On 1.2.0 the read path served the stored sidecar verbatim while the
    /// body could be (re)generated, so `.sha1` diverged from the served
    /// `maven-metadata.xml` and stayed wrong across re-deploys. #1922 made the
    /// checksum a single source of truth: the download handler recomputes it
    /// from the exact bytes the sibling `maven-metadata.xml` URL serves and
    /// never reads the stored sidecar for a metadata checksum. This pins that
    /// the planted-wrong sidecar is IGNORED and the served `.sha1`/`.md5` equal
    /// the checksum of the served metadata body — the one case #1922's tests
    /// (local-dynamic / virtual-merged / remote-bogus-upstream) did not cover.
    #[tokio::test]
    async fn test_resolver_hosted_snapshot_ignores_mismatched_sidecar_2183() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (user_id, username) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;

        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);

        let meta_path = "com/example/foo/1.0.0-SNAPSHOT/maven-metadata.xml";
        // A realistic SNAPSHOT metadata body, exactly as a Maven client renders
        // and uploads it to a hosted repo.
        let meta_v1 = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<metadata>\n",
            "  <groupId>com.example</groupId>\n",
            "  <artifactId>foo</artifactId>\n",
            "  <version>1.0.0-SNAPSHOT</version>\n",
            "  <versioning>\n",
            "    <snapshot>\n",
            "      <timestamp>20240101.000000</timestamp>\n",
            "      <buildNumber>1</buildNumber>\n",
            "    </snapshot>\n",
            "    <lastUpdated>20240101000000</lastUpdated>\n",
            "    <snapshotVersions>\n",
            "      <snapshotVersion>\n",
            "        <extension>jar</extension>\n",
            "        <value>1.0.0-20240101.000000-1</value>\n",
            "        <updated>20240101000000</updated>\n",
            "      </snapshotVersion>\n",
            "    </snapshotVersions>\n",
            "  </versioning>\n",
            "</metadata>\n",
        )
        .as_bytes();

        // The client uploads the metadata AND deliberately-WRONG sidecars.
        // (A real client uploads the correct digest, but 1.2.0's bug was that
        // AK served the STORED sidecar; planting a wrong one makes any
        // regression to that behavior unmistakable.)
        let bogus_sha1 = "0000bogussha1value000000000000000000000000";
        let bogus_md5 = "ffffbogusmd5value00000000000000f";
        let build_jar =
            |build: &str| format!("com/example/foo/1.0.0-SNAPSHOT/foo-1.0.0-{build}.jar");
        put_object(
            &state,
            &auth,
            &repo_key,
            &build_jar("20240101.000000-1"),
            b"build 1",
        )
        .await;
        put_object(&state, &auth, &repo_key, meta_path, meta_v1).await;
        put_object(
            &state,
            &auth,
            &repo_key,
            &format!("{}.sha1", meta_path),
            bogus_sha1.as_bytes(),
        )
        .await;
        put_object(
            &state,
            &auth,
            &repo_key,
            &format!("{}.md5", meta_path),
            bogus_md5.as_bytes(),
        )
        .await;

        // GET the metadata + its checksum siblings via the real download handler.
        let (sha1_body, sha1) =
            served_metadata_and_checksum(&state, &auth, &repo_key, meta_path, "sha1").await;
        let (md5_body, md5) =
            served_metadata_and_checksum(&state, &auth, &repo_key, meta_path, "md5").await;

        // The served metadata body is the SNAPSHOT index of the stored build.
        assert!(
            String::from_utf8_lossy(&sha1_body).contains("<value>1.0.0-20240101.000000-1</value>"),
            "hosted repo must serve the index of build 1"
        );
        assert_eq!(sha1_body, md5_body, "both GETs must serve identical bytes");

        // The checksum must be recomputed from the SERVED bytes — never the
        // planted-wrong stored sidecar (this is the exact #2183 assertion).
        assert_eq!(
            sha1,
            compute_checksum(&sha1_body, ChecksumType::Sha1),
            "served .sha1 must equal sha1 of the served metadata body (#2183)"
        );
        assert_ne!(
            sha1, bogus_sha1,
            "served .sha1 must NOT be the planted mismatched sidecar (#2183)"
        );
        assert_eq!(
            md5,
            compute_checksum(&md5_body, ChecksumType::Md5),
            "served .md5 must equal md5 of the served metadata body (#2183)"
        );
        assert_ne!(
            md5, bogus_md5,
            "served .md5 must NOT be the planted mismatched sidecar (#2183)"
        );

        // Re-deploy: PUT an UPDATED metadata body (new buildNumber/timestamp)
        // plus, again, a stale wrong sidecar. The served `.sha1`/`.md5` must
        // stay in lockstep with the NEW served XML — proving the checksum
        // tracks the body across re-deploy (the reporter observed the mismatch
        // persisting across re-deploys on 1.2.0).
        let meta_v2 = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<metadata>\n",
            "  <groupId>com.example</groupId>\n",
            "  <artifactId>foo</artifactId>\n",
            "  <version>1.0.0-SNAPSHOT</version>\n",
            "  <versioning>\n",
            "    <snapshot>\n",
            "      <timestamp>20240202.020202</timestamp>\n",
            "      <buildNumber>2</buildNumber>\n",
            "    </snapshot>\n",
            "    <lastUpdated>20240202020202</lastUpdated>\n",
            "    <snapshotVersions>\n",
            "      <snapshotVersion>\n",
            "        <extension>jar</extension>\n",
            "        <value>1.0.0-20240202.020202-2</value>\n",
            "        <updated>20240202020202</updated>\n",
            "      </snapshotVersion>\n",
            "    </snapshotVersions>\n",
            "  </versioning>\n",
            "</metadata>\n",
        )
        .as_bytes();
        put_object(
            &state,
            &auth,
            &repo_key,
            &build_jar("20240202.020202-2"),
            b"build 2",
        )
        .await;
        put_object(&state, &auth, &repo_key, meta_path, meta_v2).await;
        // Sidecar is still stale/wrong after re-deploy.
        put_object(
            &state,
            &auth,
            &repo_key,
            &format!("{}.sha1", meta_path),
            bogus_sha1.as_bytes(),
        )
        .await;

        let (sha1_body2, sha1_2) =
            served_metadata_and_checksum(&state, &auth, &repo_key, meta_path, "sha1").await;

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            String::from_utf8_lossy(&sha1_body2).contains("<buildNumber>2</buildNumber>"),
            "re-deploy must serve the index naming build 2"
        );
        assert_ne!(
            sha1_body2, sha1_body,
            "the re-deployed body must actually differ from the first deploy"
        );
        assert_eq!(
            sha1_2,
            compute_checksum(&sha1_body2, ChecksumType::Sha1),
            "after re-deploy the served .sha1 must track the NEW served body (#2183)"
        );
        assert_ne!(
            sha1_2, bogus_sha1,
            "re-deployed .sha1 must still ignore the planted mismatched sidecar (#2183)"
        );
    }

    /// VIRTUAL maven repo merging a LOCAL member's versions with a REMOTE
    /// member's versions proxied from upstream — exercises the CONCURRENT
    /// metadata-merge fan-out (#2069): `fetch_remote_member_metadata` plus the
    /// versions-merge loop's Remote branch. The merged document must list
    /// versions contributed by BOTH members. Uses a wiremock upstream (no real
    /// egress). DB-gated (runs in CI where Postgres exists).
    #[tokio::test]
    async fn test_virtual_metadata_merges_local_and_remote_versions_2069() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use axum::Extension;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let group_id = "com.example.cov2069merge";
        let artifact_id = "lib";
        let meta_path = format!(
            "{}/{}/maven-metadata.xml",
            group_id.replace('.', "/"),
            artifact_id
        );
        // Remote upstream serves metadata listing a version the local lacks.
        let upstream_meta = generate_metadata_xml(
            group_id,
            artifact_id,
            &["3.0.0".to_string()],
            "3.0.0",
            Some("3.0.0"),
            "20240101000000",
        );
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r".*maven-metadata\.xml$"))
            .respond_with(ResponseTemplate::new(200).set_body_string(upstream_meta))
            .mount(&mock)
            .await;

        let (local_id, _lk, dir_l) = tdh::create_repo(&pool, "local", "maven").await;
        let (remote_id, _rk, dir_r) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");
        let (user_id, username) = tdh::create_user(&pool).await;
        seed_maven_version(&pool, local_id, user_id, group_id, artifact_id, "1.0.0").await;

        // Virtual repo: local (priority 0) + remote (priority 1).
        let virtual_id = uuid::Uuid::new_v4();
        let virtual_key = format!("v-cov2069-{}", virtual_id.simple());
        let virtual_dir = std::env::temp_dir().join(format!("cov2069-{}", virtual_id));
        std::fs::create_dir_all(&virtual_dir).expect("create virtual dir");
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'virtual'::repository_type, 'maven'::repository_format)",
        )
        .bind(virtual_id)
        .bind(&virtual_key)
        .bind(&virtual_key)
        .bind(&*virtual_dir.to_string_lossy())
        .execute(&pool)
        .await
        .expect("insert virtual repo");
        for (i, m) in [local_id, remote_id].iter().enumerate() {
            sqlx::query(
                "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
                 VALUES ($1, $2, $3)",
            )
            .bind(virtual_id)
            .bind(m)
            .bind(i as i32)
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
                .bind(vec![local_id, remote_id])
                .execute(&pool)
                .await
                .expect("publish virtual members");
        }

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir_r.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir_r.to_str().unwrap(), proxy);
        let auth = tdh::make_auth(user_id, &username);

        let resp = download(
            State(state.clone()),
            Extension(Some(auth.clone())),
            Path((virtual_key.clone(), meta_path.clone())),
            HeaderMap::new(),
            Default::default(),
        )
        .await
        .expect("virtual metadata download must succeed");
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("read merged metadata body");
        let body_str = String::from_utf8(body.to_vec()).expect("merged metadata is utf-8");

        // cleanup
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, local_id, user_id).await;
        tdh::cleanup(&pool, remote_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir_l);
        let _ = std::fs::remove_dir_all(&dir_r);
        let _ = std::fs::remove_dir_all(&virtual_dir);

        assert!(
            body_str.contains("1.0.0") && body_str.contains("3.0.0"),
            "virtual maven metadata must merge LOCAL (1.0.0) + REMOTE (3.0.0) \
             versions via the concurrent fan-out (#2069); got: {body_str}"
        );
    }

    /// #4508 / #5621: a virtual's Remote member whose upstream stalls must
    /// not hold every `maven-metadata.xml` miss for the upstream's full
    /// timeout. The member fetch is bounded by the member deadline; a member
    /// that misses it is unavailable (it used to fail the request with a 502
    /// naming it), so with no other member holding the document the answer
    /// is the retryable 503.
    #[tokio::test]
    async fn test_virtual_metadata_stalled_member_answers_503_within_the_deadline_5621() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use axum::Extension;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let meta_path = "com/example/stall4508/lib/maven-metadata.xml".to_string();
        // #5823: an upstream that never answers, so the outcome cannot hinge
        // on how fast a loaded runner is.
        let mock = tdh::SilentUpstream::start().await;

        let (local_id, _lk, dir_l) = tdh::create_repo(&pool, "local", "maven").await;
        let (remote_id, remote_key, dir_r) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");
        let (virtual_id, virtual_key, dir_v) = tdh::create_repo(&pool, "virtual", "maven").await;
        for id in [local_id, remote_id, virtual_id] {
            tdh::publish_repo(&pool, id).await;
        }
        tdh::link_virtual_member(&pool, virtual_id, local_id, 1).await;
        tdh::link_virtual_member(&pool, virtual_id, remote_id, 2).await;

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir_r.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir_r.to_str().unwrap(), proxy);

        let started = std::time::Instant::now();
        let result = crate::api::handlers::proxy_helpers::with_virtual_member_deadline(
            Duration::from_secs(2),
            download(
                State(state.clone()),
                Extension(None),
                Path((virtual_key.clone(), meta_path.clone())),
                HeaderMap::new(),
                Default::default(),
            ),
        )
        .await;
        let elapsed = started.elapsed();

        for (id, dir) in [
            (local_id, &dir_l),
            (remote_id, &dir_r),
            (virtual_id, &dir_v),
        ] {
            tdh::cleanup_member_repo(&pool, id, dir).await;
        }

        let response = match result {
            Ok(r) => r,
            Err(r) => r,
        };
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("read body");
        let body = String::from_utf8_lossy(&body);
        let _ = remote_key;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(
            elapsed < Duration::from_secs(15),
            "the deadline must bound the wait: took {elapsed:?}"
        );
    }

    /// A Virtual whose Remote members each point at `upstreams[i]` (member
    /// priority = index), for the #5621 metadata-merge tests. Returns the
    /// virtual's id and key and every repo to clean up.
    async fn metadata_outage_virtual_5621(
        pool: &sqlx::PgPool,
        upstreams: &[String],
    ) -> (uuid::Uuid, String, Vec<(uuid::Uuid, std::path::PathBuf)>) {
        use crate::api::handlers::test_db_helpers as tdh;
        let (virtual_id, virtual_key, dir_v) = tdh::create_repo(pool, "virtual", "maven").await;
        tdh::publish_repo(pool, virtual_id).await;
        let mut repos = vec![(virtual_id, dir_v)];
        for (priority, upstream) in upstreams.iter().enumerate() {
            let (id, _, dir) = tdh::create_repo(pool, "remote", "maven").await;
            sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                .bind(upstream)
                .bind(id)
                .execute(pool)
                .await
                .expect("point remote upstream at mock");
            tdh::publish_repo(pool, id).await;
            tdh::link_virtual_member(pool, virtual_id, id, priority as i32).await;
            repos.push((id, dir));
        }
        (virtual_id, virtual_key, repos)
    }

    /// #5673: the plugin-prefix second pass of a Virtual GA metadata merge
    /// re-fetched every Remote member, including ones the first pass had
    /// just found unavailable, so an outage cost twice the upstream connect
    /// timeout before the 503. A member found unavailable is asked once per
    /// request; the answer is still the retryable 503.
    #[tokio::test]
    async fn test_virtual_metadata_second_pass_skips_unavailable_members_5673() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let upstream = MockServer::start().await;
        Mock::given(path_regex("^/down/"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&upstream)
            .await;
        Mock::given(path_regex("^/miss/"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        let scratch = std::env::temp_dir().join(format!("mvn5673-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), scratch.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), scratch.to_str().unwrap(), proxy);
        let members = [
            format!("{}/down", upstream.uri()),
            format!("{}/miss", upstream.uri()),
        ];
        let (_, virtual_key, repos) = metadata_outage_virtual_5621(&pool, &members).await;

        let (status, body, _) = tdh::send_with_headers(
            tdh::router_anon(router(), state.clone()),
            tdh::get(format!(
                "/{virtual_key}/com/outage5673/lib/maven-metadata.xml"
            )),
        )
        .await;
        let requests = upstream.received_requests().await.unwrap_or_default();
        let count = |prefix: &str| {
            requests
                .iter()
                .filter(|r| r.url.path().starts_with(prefix))
                .count()
        };
        let (down, miss) = (count("/down/"), count("/miss/"));
        for (id, dir) in &repos {
            tdh::cleanup_member_repo(&pool, *id, dir).await;
        }
        let _ = std::fs::remove_dir_all(&scratch);

        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            down, 1,
            "the unavailable member must be asked once per request, not again \
             by the plugin-prefix pass"
        );
        assert!(miss >= 1, "the answering member is still asked");
    }

    /// #5621: GET `maven-metadata.xml` (and its checksum sidecars) through a
    /// Virtual whose members all could not answer (an upstream 503, a refused
    /// connection) must answer a retryable 503 with `Retry-After`, never the
    /// `404 Metadata not found` Maven and Gradle cache as "no versions"; and
    /// the empty merge must not be cached, so the next request after the
    /// members recover is served. Members that all answer a permanent 404
    /// keep the definitive 404; one healthy member is merged as before. A
    /// virtual that explicitly sets `virtual_member_fallback = strict` gets
    /// the retryable 503 for that partial merge too (#5777).
    #[tokio::test]
    async fn test_virtual_metadata_member_outage_answers_503_not_404_5621() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let group_path = "com/outage5621/lib";
        let upstream_meta = generate_metadata_xml(
            "com.outage5621",
            "lib",
            &["2.0.0".to_string()],
            "2.0.0",
            Some("2.0.0"),
            "20240101000000",
        );
        let upstream = MockServer::start().await;
        Mock::given(path_regex("^/down/"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&upstream)
            .await;
        Mock::given(path_regex("^/miss/"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        Mock::given(path_regex("^/ok/.*maven-metadata\\.xml$"))
            .respond_with(ResponseTemplate::new(200).set_body_string(upstream_meta))
            .mount(&upstream)
            .await;
        // Nothing listens on port 1: a transport failure, not an HTTP answer.
        let refused = "http://127.0.0.1:1".to_string();
        let at = |prefix: &str| format!("{}/{prefix}", upstream.uri());

        let scratch = std::env::temp_dir().join(format!("mvn5621-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), scratch.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), scratch.to_str().unwrap(), proxy);

        let mut outcomes = Vec::new();
        let mut cached_after_outage = Vec::new();
        let mut cleanup = Vec::new();
        for (case, members) in [
            ("all unavailable", vec![at("down"), refused.clone()]),
            ("all 404", vec![at("miss"), at("miss")]),
            ("unavailable + healthy", vec![at("down"), at("ok")]),
        ] {
            let (virtual_id, virtual_key, repos) =
                metadata_outage_virtual_5621(&pool, &members).await;
            for suffix in ["", ".sha1", ".md5", ".sha256"] {
                let (status, body, headers) = tdh::send_with_headers(
                    tdh::router_anon(router(), state.clone()),
                    tdh::get(format!(
                        "/{virtual_key}/{group_path}/maven-metadata.xml{suffix}"
                    )),
                )
                .await;
                outcomes.push((
                    case,
                    suffix,
                    status,
                    headers
                        .get(axum::http::header::RETRY_AFTER)
                        .map(|v| v.to_str().unwrap_or_default().to_string()),
                    String::from_utf8_lossy(&body).to_string(),
                ));
            }
            if case == "all unavailable" {
                let key = (virtual_id, "com.outage5621".to_string(), "lib".to_string());
                cached_after_outage.push(VIRTUAL_MAVEN_METADATA_CACHE.get(&key).await);
            }
            cleanup.extend(repos);
        }
        for (id, dir) in &cleanup {
            tdh::cleanup_member_repo(&pool, *id, dir).await;
        }
        let _ = std::fs::remove_dir_all(&scratch);

        for (case, suffix, status, retry_after, body) in &outcomes {
            match *case {
                "all unavailable" => {
                    assert_eq!(
                        *status,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "{case} {suffix}: every member unavailable must answer 503, not a \
                         cacheable 404: {body}"
                    );
                    assert_eq!(
                        retry_after.as_deref(),
                        Some(crate::error::RETRY_AFTER_SECS_ON_503),
                        "{case} {suffix}: the 503 must carry Retry-After"
                    );
                }
                "all 404" => assert_eq!(
                    *status,
                    StatusCode::NOT_FOUND,
                    "{case} {suffix}: a genuine miss stays 404: {body}"
                ),
                _ => {
                    assert_eq!(*status, StatusCode::OK, "{case} {suffix}: {body}");
                    if suffix.is_empty() {
                        assert!(
                            body.contains("<version>2.0.0</version>"),
                            "{case}: the healthy member's versions are served: {body}"
                        );
                    }
                }
            }
        }
        assert_eq!(
            cached_after_outage,
            vec![None],
            "an empty merge with an unavailable member must not be cached (#5621)"
        );
    }

    /// #5777: a Virtual that explicitly sets
    /// `virtual_member_fallback = strict` answers the retryable 503 when a
    /// metadata merge has an unavailable member, even if another member
    /// answered. With the default `available` the #5809 partial merge is
    /// kept: marked partial and uncacheable, with the healthy version listed.
    #[tokio::test]
    async fn test_virtual_metadata_strict_fallback_answers_503_5777() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let upstream_meta = generate_metadata_xml(
            "com.strict5777",
            "lib",
            &["2.0.0".to_string()],
            "2.0.0",
            Some("2.0.0"),
            "20240101000000",
        );
        let upstream = MockServer::start().await;
        Mock::given(path_regex("^/down/"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&upstream)
            .await;
        Mock::given(path_regex("^/ok/.*maven-metadata\\.xml$"))
            .respond_with(ResponseTemplate::new(200).set_body_string(upstream_meta))
            .mount(&upstream)
            .await;
        let scratch = std::env::temp_dir().join(format!("mvn5777s-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), scratch.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), scratch.to_str().unwrap(), proxy);
        let members = [
            format!("{}/down", upstream.uri()),
            format!("{}/ok", upstream.uri()),
        ];
        let (virtual_id, virtual_key, repos) = metadata_outage_virtual_5621(&pool, &members).await;
        let down_key: String = sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
            .bind(repos[1].0)
            .fetch_one(&pool)
            .await
            .expect("down member key");
        let path = format!("/{virtual_key}/com/strict5777/lib/maven-metadata.xml");

        let (partial_status, partial_body, partial_headers) = tdh::send_with_headers(
            tdh::router_anon(router(), state.clone()),
            tdh::get(path.clone()),
        )
        .await;
        set_member_fallback_5810(&pool, virtual_id, "strict").await;
        let mut strict_answers = Vec::new();
        for suffix in ["", ".sha1"] {
            strict_answers.push((
                suffix,
                tdh::send_with_headers(
                    tdh::router_anon(router(), state.clone()),
                    tdh::get(format!("{path}{suffix}")),
                )
                .await,
            ));
        }
        let key = (virtual_id, "com.strict5777".to_string(), "lib".to_string());
        let cached = VIRTUAL_MAVEN_METADATA_CACHE.get(&key).await;
        for (id, dir) in &repos {
            tdh::cleanup_member_repo(&pool, *id, dir).await;
        }
        let _ = std::fs::remove_dir_all(&scratch);

        let partial_body = String::from_utf8_lossy(&partial_body);
        assert_eq!(
            partial_status,
            StatusCode::OK,
            "the default keeps #5809's partial merge: {partial_body}"
        );
        assert!(
            partial_body.contains("<version>2.0.0</version>"),
            "the healthy member's versions are served: {partial_body}"
        );
        assert_eq!(
            partial_headers
                .get(crate::api::handlers::proxy_helpers::PARTIAL_MEMBERS_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(down_key.as_str()),
            "the default partial merge names the member it lacks"
        );
        assert_eq!(
            partial_headers
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        for (suffix, (status, body, headers)) in &strict_answers {
            assert_eq!(
                *status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{suffix}: {}",
                String::from_utf8_lossy(body)
            );
            assert_eq!(
                headers
                    .get(axum::http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some(crate::error::RETRY_AFTER_SECS_ON_503),
                "{suffix}: the strict 503 must carry Retry-After"
            );
        }
        assert_eq!(
            cached, None,
            "a merge built without an unavailable member must not be cached (#5621, #5777)"
        );
    }

    /// #5621: a Remote member that misses the member deadline in front of a
    /// healthy one used to fail the whole merge with 502. It is left out: the
    /// healthy member's versions are served for the metadata and its
    /// checksums, marked partial and uncacheable, and the merge is not kept
    /// in the virtual metadata cache, so the next request asks the member
    /// again.
    #[tokio::test]
    async fn test_virtual_metadata_stalled_member_is_left_out_5621() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let upstream_meta = generate_metadata_xml(
            "com.stall5621",
            "lib",
            &["2.0.0".to_string()],
            "2.0.0",
            Some("2.0.0"),
            "20240101000000",
        );
        let upstream = MockServer::start().await;
        Mock::given(path_regex("^/ok/.*maven-metadata\\.xml$"))
            .respond_with(ResponseTemplate::new(200).set_body_string(upstream_meta))
            .mount(&upstream)
            .await;
        let scratch = std::env::temp_dir().join(format!("mvn5621s-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), scratch.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), scratch.to_str().unwrap(), proxy);
        // #5823: the hung member never answers, so the outcome cannot hinge
        // on how fast a loaded runner is.
        let hung = tdh::SilentUpstream::start().await;
        let members = [
            format!("{}/hung", hung.uri()),
            format!("{}/ok", upstream.uri()),
        ];
        let (virtual_id, virtual_key, repos) = metadata_outage_virtual_5621(&pool, &members).await;
        let hung_key: String = sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
            .bind(repos[1].0)
            .fetch_one(&pool)
            .await
            .expect("hung member key");

        let started = std::time::Instant::now();
        let mut answers = Vec::new();
        for suffix in ["", ".sha1"] {
            answers.push((
                suffix,
                crate::api::handlers::proxy_helpers::with_virtual_member_deadline(
                    // #5823: generous, so the healthy member (an immediate
                    // local answer) is always inside it.
                    Duration::from_secs(5),
                    tdh::send_with_headers(
                        tdh::router_anon(router(), state.clone()),
                        tdh::get(format!(
                            "/{virtual_key}/com/stall5621/lib/maven-metadata.xml{suffix}"
                        )),
                    ),
                )
                .await,
            ));
        }
        let elapsed = started.elapsed();
        let key = (virtual_id, "com.stall5621".to_string(), "lib".to_string());
        let cached = VIRTUAL_MAVEN_METADATA_CACHE.get(&key).await;
        for (id, dir) in &repos {
            tdh::cleanup_member_repo(&pool, *id, dir).await;
        }
        let _ = std::fs::remove_dir_all(&scratch);

        for (suffix, (status, body, headers)) in &answers {
            let body = String::from_utf8_lossy(body);
            assert_eq!(*status, StatusCode::OK, "{suffix}: {body}");
            if suffix.is_empty() {
                assert!(
                    body.contains("<version>2.0.0</version>"),
                    "the healthy member's versions are served: {body}"
                );
            }
            assert_eq!(
                headers
                    .get(crate::api::handlers::proxy_helpers::PARTIAL_MEMBERS_HEADER)
                    .and_then(|v| v.to_str().ok()),
                Some(hung_key.as_str()),
                "{suffix}: the response names the member it lacks"
            );
            assert_eq!(
                headers
                    .get(axum::http::header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-store"),
                "{suffix}"
            );
            assert!(headers.get(axum::http::header::ETAG).is_none(), "{suffix}");
        }
        assert!(
            elapsed < Duration::from_secs(30),
            "the deadline must bound the wait: took {elapsed:?}"
        );
        assert_eq!(
            cached, None,
            "a merge built without an unavailable member must not be cached (#5621)"
        );
    }

    /// #5810: a JAR downloaded through a Virtual whose higher-priority
    /// Remote member accepts the connection and never answers is served
    /// from the healthy lower member once the download deadline passes,
    /// instead of after the upstream read timeout (60 s; the #5621 report
    /// measured 60.4 s).
    #[tokio::test]
    async fn test_virtual_download_passes_hung_member_at_deadline_5810() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let jar = b"PK\x03\x04 healthy member jar 5810".to_vec();
        let upstream = MockServer::start().await;
        Mock::given(path_regex(r"^/ok/com/hung5810/lib/1\.0/lib-1\.0\.jar$"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(jar.clone()))
            .mount(&upstream)
            .await;
        let scratch = std::env::temp_dir().join(format!("mvn5810-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), scratch.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), scratch.to_str().unwrap(), proxy);
        let hung = tdh::SilentUpstream::start().await;
        let members = [
            format!("{}/hung", hung.uri()),
            format!("{}/ok", upstream.uri()),
        ];
        let (_, virtual_key, repos) = metadata_outage_virtual_5621(&pool, &members).await;

        let started = std::time::Instant::now();
        let (status, body, _) =
            crate::api::handlers::proxy_helpers::with_virtual_member_download_deadline(
                Some(Duration::from_secs(2)),
                tdh::send_with_headers(
                    tdh::router_anon(router(), state.clone()),
                    tdh::get(format!("/{virtual_key}/com/hung5810/lib/1.0/lib-1.0.jar")),
                ),
            )
            .await;
        let elapsed = started.elapsed();
        for (id, dir) in &repos {
            tdh::cleanup_member_repo(&pool, *id, dir).await;
        }
        let _ = std::fs::remove_dir_all(&scratch);

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(body.as_ref(), jar.as_slice(), "the healthy member's bytes");
        assert!(
            elapsed < Duration::from_secs(30),
            "the download deadline must bound the wait, not the 60 s read timeout: \
             took {elapsed:?}"
        );
    }

    /// Set the Virtual's `virtual_member_fallback` (#5810) the way the
    /// repository API stores it.
    async fn set_member_fallback_5810(pool: &sqlx::PgPool, virtual_id: uuid::Uuid, mode: &str) {
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) VALUES ($1, $2, $3) \
             ON CONFLICT (repository_id, key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(virtual_id)
        .bind(crate::api::handlers::proxy_helpers::VIRTUAL_MEMBER_FALLBACK_CONFIG_KEY)
        .bind(mode)
        .execute(pool)
        .await
        .expect("store virtual_member_fallback");
    }

    /// #5810: a JAR through a Virtual `[503 member, healthy member]` set to
    /// `virtual_member_fallback = strict` answers the retryable 503 with
    /// `Retry-After`, and the healthy member's bytes are not served (it is
    /// not even asked); the same Virtual set to `available` serves them.
    #[tokio::test]
    async fn test_virtual_download_strict_fallback_answers_503_5810() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let jar = b"PK\x03\x04 healthy member jar strict 5810".to_vec();
        let upstream = MockServer::start().await;
        Mock::given(path_regex("^/down/"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&upstream)
            .await;
        Mock::given(path_regex(r"^/ok/com/strict5810/lib/1\.0/lib-1\.0\.jar$"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(jar.clone()))
            .mount(&upstream)
            .await;
        let scratch = std::env::temp_dir().join(format!("mvn5810s-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), scratch.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), scratch.to_str().unwrap(), proxy);
        let members = [
            format!("{}/down", upstream.uri()),
            format!("{}/ok", upstream.uri()),
        ];
        let (virtual_id, virtual_key, repos) = metadata_outage_virtual_5621(&pool, &members).await;
        let jar_path = format!("/{virtual_key}/com/strict5810/lib/1.0/lib-1.0.jar");
        let ok_dialled = || {
            let upstream = &upstream;
            async move {
                upstream
                    .received_requests()
                    .await
                    .unwrap_or_default()
                    .iter()
                    .filter(|r| r.url.path().starts_with("/ok/"))
                    .count()
            }
        };

        set_member_fallback_5810(&pool, virtual_id, "strict").await;
        let (strict_status, strict_body, strict_headers) = tdh::send_with_headers(
            tdh::router_anon(router(), state.clone()),
            tdh::get(jar_path.clone()),
        )
        .await;
        let ok_dialled_strict = ok_dialled().await;

        set_member_fallback_5810(&pool, virtual_id, "available").await;
        let (available_status, available_body, _) = tdh::send_with_headers(
            tdh::router_anon(router(), state.clone()),
            tdh::get(jar_path),
        )
        .await;
        for (id, dir) in &repos {
            tdh::cleanup_member_repo(&pool, *id, dir).await;
        }
        let _ = std::fs::remove_dir_all(&scratch);

        assert_eq!(
            strict_status,
            StatusCode::SERVICE_UNAVAILABLE,
            "strict: {}",
            String::from_utf8_lossy(&strict_body)
        );
        assert!(
            strict_headers.contains_key(axum::http::header::RETRY_AFTER),
            "the strict 503 is retryable: {strict_headers:?}"
        );
        assert_ne!(
            strict_body.as_ref(),
            jar.as_slice(),
            "strict: the lower member's bytes are not served"
        );
        assert_eq!(
            ok_dialled_strict, 0,
            "strict: the lower member is not asked"
        );
        assert_eq!(
            available_status,
            StatusCode::OK,
            "available: {}",
            String::from_utf8_lossy(&available_body)
        );
        assert_eq!(available_body.as_ref(), jar.as_slice());
    }

    /// #5810: in strict mode a hung higher member adds the download
    /// deadline and then answers 503, never the lower member's JAR.
    #[tokio::test]
    async fn test_virtual_download_strict_fallback_hung_member_503_at_deadline_5810() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let upstream = MockServer::start().await;
        Mock::given(path_regex("^/ok/"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"jar-strict-5810".to_vec()))
            .mount(&upstream)
            .await;
        let scratch = std::env::temp_dir().join(format!("mvn5810h-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), scratch.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), scratch.to_str().unwrap(), proxy);
        let hung = tdh::SilentUpstream::start().await;
        let members = [
            format!("{}/hung", hung.uri()),
            format!("{}/ok", upstream.uri()),
        ];
        let (virtual_id, virtual_key, repos) = metadata_outage_virtual_5621(&pool, &members).await;
        set_member_fallback_5810(&pool, virtual_id, "strict").await;

        let started = std::time::Instant::now();
        let (status, body, headers) =
            crate::api::handlers::proxy_helpers::with_virtual_member_download_deadline(
                Some(Duration::from_secs(2)),
                tdh::send_with_headers(
                    tdh::router_anon(router(), state.clone()),
                    tdh::get(format!("/{virtual_key}/com/hung5810s/lib/1.0/lib-1.0.jar")),
                ),
            )
            .await;
        let elapsed = started.elapsed();
        for (id, dir) in &repos {
            tdh::cleanup_member_repo(&pool, *id, dir).await;
        }
        let _ = std::fs::remove_dir_all(&scratch);

        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert!(headers.contains_key(axum::http::header::RETRY_AFTER));
        assert!(
            elapsed < Duration::from_secs(30),
            "the deadline bounds the wait: took {elapsed:?}"
        );
    }

    /// #5810: a member answering `5xx` opens its download breaker after
    /// `AK_VIRTUAL_MEMBER_BREAKER_FAILURES` (3) downloads in a row, and is
    /// then skipped without being dialled; a member answering `404` is
    /// dialled on every download, because a `404` never trips it.
    #[tokio::test]
    async fn test_virtual_download_breaker_trips_on_5xx_not_404_5810() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let upstream = MockServer::start().await;
        Mock::given(path_regex("^/down/"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&upstream)
            .await;
        Mock::given(path_regex("^/miss/"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        Mock::given(path_regex("^/ok/"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"jar-5810".to_vec()))
            .mount(&upstream)
            .await;
        let scratch = std::env::temp_dir().join(format!("mvn5810b-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), scratch.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), scratch.to_str().unwrap(), proxy);
        let members = [
            format!("{}/down", upstream.uri()),
            format!("{}/miss", upstream.uri()),
            format!("{}/ok", upstream.uri()),
        ];
        let (_, virtual_key, repos) = metadata_outage_virtual_5621(&pool, &members).await;

        let dialled = |prefix: &'static str| {
            let upstream = &upstream;
            async move {
                upstream
                    .received_requests()
                    .await
                    .unwrap_or_default()
                    .iter()
                    .filter(|r| r.url.path().starts_with(prefix))
                    .count()
            }
        };
        let mut statuses = Vec::new();
        let mut counts = Vec::new();
        for n in 1..=5 {
            let (status, _, _) = tdh::send_with_headers(
                tdh::router_anon(router(), state.clone()),
                tdh::get(format!(
                    "/{virtual_key}/com/breaker5810/lib/{n}.0/lib-{n}.0.jar"
                )),
            )
            .await;
            statuses.push(status);
            counts.push((dialled("/down/").await, dialled("/miss/").await));
        }
        for (id, dir) in &repos {
            tdh::cleanup_member_repo(&pool, *id, dir).await;
        }
        let _ = std::fs::remove_dir_all(&scratch);

        assert!(
            statuses.iter().all(|s| *s == StatusCode::OK),
            "the healthy member serves every download: {statuses:?}"
        );
        let (down_after_3, miss_after_3) = counts[2];
        let (down_after_5, miss_after_5) = counts[4];
        assert!(down_after_3 > 0, "{counts:?}");
        assert_eq!(
            down_after_5, down_after_3,
            "after 3 failures the 5xx member is no longer dialled: {counts:?}"
        );
        assert!(
            miss_after_5 > miss_after_3,
            "a 404 member is still dialled on every download: {counts:?}"
        );
    }

    /// #5616: a Remote `maven-metadata.xml` (and its checksum) served under
    /// the `stale-if-error` grace, because the upstream answers 503 after
    /// the cached copy's TTL lapsed, carries `Warning: 110` and
    /// `X-AK-Stale-Since` like every other stale serve (#4581); so does a
    /// Virtual merge built from that member's stale copy.
    #[tokio::test]
    async fn test_remote_metadata_served_stale_is_marked_5616() {
        use crate::api::handlers::proxy_helpers::{STALE_SINCE_HEADER, STALE_WARNING};
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let upstream_meta = generate_metadata_xml(
            "com.stale5616",
            "lib",
            &["1.0.0".to_string()],
            "1.0.0",
            Some("1.0.0"),
            "20240101000000",
        );
        let upstream = MockServer::start().await;
        Mock::given(path_regex(".*maven-metadata\\.xml$"))
            .respond_with(ResponseTemplate::new(200).set_body_string(upstream_meta))
            .mount(&upstream)
            .await;
        let (virtual_id, virtual_key, repos) =
            metadata_outage_virtual_5621(&pool, &[upstream.uri()]).await;
        let remote_id = repos[1].0;
        let remote_key: String = sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
            .bind(remote_id)
            .fetch_one(&pool)
            .await
            .expect("remote key");
        // A one-second TTL, so the cached copy is past it a moment later.
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'cache_ttl_secs', '1')",
        )
        .bind(remote_id)
        .execute(&pool)
        .await
        .expect("store cache_ttl_secs");
        let scratch = std::env::temp_dir().join(format!("mvn5616-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), scratch.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), scratch.to_str().unwrap(), proxy);
        let get = |repo: &str, suffix: &str| {
            tdh::send_with_headers(
                tdh::router_anon(router(), state.clone()),
                tdh::get(format!(
                    "/{repo}/com/stale5616/lib/maven-metadata.xml{suffix}"
                )),
            )
        };

        let (fresh_status, _, fresh_headers) = get(&remote_key, "").await;
        tokio::time::sleep(Duration::from_millis(2100)).await;
        upstream.reset().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(503))
            .mount(&upstream)
            .await;
        let mut stale = Vec::new();
        for (repo, suffix) in [
            (remote_key.as_str(), ""),
            (remote_key.as_str(), ".sha1"),
            (virtual_key.as_str(), ""),
            (virtual_key.as_str(), ".sha1"),
        ] {
            stale.push((repo.to_string(), suffix, get(repo, suffix).await));
        }
        let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await;
        let _ = virtual_id;
        for (id, dir) in &repos {
            tdh::cleanup_member_repo(&pool, *id, dir).await;
        }
        let _ = std::fs::remove_dir_all(&scratch);

        assert_eq!(fresh_status, StatusCode::OK);
        assert!(fresh_headers.get(STALE_SINCE_HEADER).is_none());
        for (repo, suffix, (status, body, headers)) in &stale {
            let body = String::from_utf8_lossy(body);
            assert_eq!(
                *status,
                StatusCode::OK,
                "{repo} {suffix}: stale-if-error: {body}"
            );
            assert!(
                headers
                    .get_all(axum::http::header::WARNING)
                    .iter()
                    .any(|v| v.to_str().ok() == Some(STALE_WARNING)),
                "{repo} {suffix}: Warning: 110 missing: {headers:?}"
            );
            assert!(
                headers.get(STALE_SINCE_HEADER).is_some(),
                "{repo} {suffix}: X-AK-Stale-Since missing: {headers:?}"
            );
        }
    }

    /// #1562: a virtual repo must serve an artifact that one of its REMOTE
    /// members can proxy-fetch on first request, even when no local member
    /// holds it (e.g. a remote-only parent POM like `io.confluent:common`).
    /// Reproduces the reported 404: a `.pom` that the remote member serves
    /// 200 directly must also resolve 200 through the virtual, with a
    /// non-remote (local) member listed at higher priority that does NOT
    /// hold the artifact.
    ///
    /// The `serve_artifact` virtual branch routes Remote members through
    /// `resolve_virtual_download_from_members` ->
    /// `ProxyService::fetch_artifact_streaming` — the same helper the direct
    /// Remote path uses — so the fall-through to the remote member must
    /// stream the upstream POM rather than 404. This test pins that
    /// behaviour so the buffered-helper regression cannot return.
    #[tokio::test]
    async fn test_virtual_serves_remote_only_pom_through_local_priority_member_1562() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use axum::Extension;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // Remote-only artifact path (a parent POM not cached anywhere local).
        let pom_path = "io/confluent/common/5.3.1/common-5.3.1.pom";
        let pom_body = "<project><artifactId>common</artifactId></project>";

        // Upstream serves the POM for the exact path; 404 for anything else.
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(pom_body))
            .mount(&mock)
            .await;

        // Remote member pointed at the mock. Deliberately PRIVATE to mirror a
        // proxy of an upstream that the operator has not marked public; the
        // direct-read middleware still allows an authenticated caller via the
        // looser `is_public || has_auth` model.
        let (remote_id, _remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1, is_public = false WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");

        // Local member that does NOT hold the artifact, listed at higher
        // priority than the remote so the loop must fall through to it.
        let (local_id, _local_key, _ldir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(local_id)
            .execute(&pool)
            .await
            .expect("make local member public");

        // Virtual repo with [local (prio 1), remote (prio 2)].
        let (virtual_id, virtual_key, _vdir) = tdh::create_repo(&pool, "virtual", "maven").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1), ($1, $3, 2)",
        )
        .bind(virtual_id)
        .bind(local_id)
        .bind(remote_id)
        .execute(&pool)
        .await
        .expect("link local (prio 1) and remote (prio 2) as virtual members");
        // #3178: the virtual byte/metadata paths filter members by CALLER using
        // `require_visible`. This fixture is about resolution order, not
        // authorization, so publish the members -- `require_visible`
        // early-returns on a public repo. (Before #3178 the fixture passed
        // with private members because the predicate fell open for any
        // authenticated caller; that fail-open is the bug.) Authorization is
        // covered by `repositories::virtual_member_authz_tests`.
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = ANY($1)")
            .bind(vec![local_id, remote_id])
            .execute(&pool)
            .await
            .expect("publish virtual members");

        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);

        // An ordinary authenticated caller (JWT/session: not repo-scoped).
        let auth = tdh::make_auth(uuid::Uuid::new_v4(), "ph-1562-user");

        // The caller through the virtual must resolve 200 from the remote
        // member (the artifact lives only there).
        let resp = download(
            State(state.clone()),
            Extension(Some(auth)),
            Path((virtual_key.clone(), pom_path.to_string())),
            HeaderMap::new(),
            Default::default(),
        )
        .await;

        // cleanup (members cascade on repo delete).
        for id in [virtual_id, remote_id, local_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        let _ = std::fs::remove_dir_all(&dir);

        let resp = resp.expect("virtual must serve the remote-only POM, not 404 (#1562)");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "virtual repo must proxy the remote-only POM with 200 (#1562)"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("read body");
        assert_eq!(
            &body[..],
            pom_body.as_bytes(),
            "virtual must return the upstream POM bytes (#1562)"
        );
    }

    // -- #2302: in-process virtual-repo metadata merge cache --------------

    #[tokio::test]
    async fn test_virtual_maven_metadata_cache_caches_positive_result() {
        let repo_id = Uuid::new_v4();
        let group = format!("g-{}", Uuid::new_v4());
        let artifact = format!("a-{}", Uuid::new_v4());
        let key: VirtualMetadataCacheKey = (repo_id, group.clone(), artifact.clone());
        VIRTUAL_MAVEN_METADATA_CACHE
            .insert(key.clone(), Some(Bytes::from_static(b"<merged/>")))
            .await;
        let cached = VIRTUAL_MAVEN_METADATA_CACHE.get(&key).await;
        assert!(
            matches!(cached, Some(Some(_))),
            "Some(Some(_)) on a positive cache entry"
        );
        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&key).await;
    }

    #[tokio::test]
    async fn test_virtual_maven_metadata_cache_caches_definitive_miss() {
        let repo_id = Uuid::new_v4();
        let key: VirtualMetadataCacheKey = (repo_id, "g".to_string(), "a".to_string());
        VIRTUAL_MAVEN_METADATA_CACHE.insert(key.clone(), None).await;
        let cached = VIRTUAL_MAVEN_METADATA_CACHE.get(&key).await;
        assert!(
            matches!(cached, Some(None)),
            "Some(None) signals a known-empty merge (do not re-iterate members)"
        );
        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&key).await;
    }

    #[tokio::test]
    async fn test_virtual_maven_metadata_cache_isolates_keys() {
        let repo_id = Uuid::new_v4();
        let key_a: VirtualMetadataCacheKey = (repo_id, "g1".to_string(), "a1".to_string());
        let key_b: VirtualMetadataCacheKey = (repo_id, "g2".to_string(), "a2".to_string());
        VIRTUAL_MAVEN_METADATA_CACHE
            .insert(key_a.clone(), Some(Bytes::from_static(b"a")))
            .await;
        VIRTUAL_MAVEN_METADATA_CACHE
            .insert(key_b.clone(), Some(Bytes::from_static(b"b")))
            .await;
        assert_eq!(
            VIRTUAL_MAVEN_METADATA_CACHE
                .get(&key_a)
                .await
                .unwrap()
                .unwrap(),
            Bytes::from_static(b"a"),
        );
        assert_eq!(
            VIRTUAL_MAVEN_METADATA_CACHE
                .get(&key_b)
                .await
                .unwrap()
                .unwrap(),
            Bytes::from_static(b"b"),
        );
        assert_ne!(key_a, key_b);
        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&key_a).await;
        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&key_b).await;
    }

    /// #2328: a local member owning ONE version of a Maven coordinate must
    /// not shadow the virtual repo's remote members for OTHER versions of
    /// the same coordinate. The GA-granular shadowing guard suppressed the
    /// proxy fan-out for every version once any version existed locally, so
    /// a request for a remote-only version 404'd. The GAV-granular guard
    /// only fires for the exact G:A:V the local member owns.
    ///
    /// Same topology as the #1562 test ([local prio 1, remote prio 2]) but
    /// with the local member owning `io.confluent:common:5.2.0`. The
    /// remote-only `5.3.1` must stream from upstream (was 404), while the
    /// locally owned `5.2.0` must still be served by the LOCAL member —
    /// the dependency-confusion protection for the owned GAV is retained.
    #[tokio::test]
    async fn test_virtual_serves_remote_only_pom_when_local_owns_other_version_2328() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, State};
        use axum::Extension;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // Remote-only version vs. locally owned version of the SAME GA.
        let remote_pom_path = "io/confluent/common/5.3.1/common-5.3.1.pom";
        let remote_pom_body = "<project><version>5.3.1</version></project>";
        let local_pom_path = "io/confluent/common/5.2.0/common-5.2.0.pom";
        let local_pom_body = "<project><version>5.2.0</version></project>";

        // Upstream serves the remote body for every GET; the bodies differ
        // so the response provenance (local vs. upstream) is observable.
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(remote_pom_body))
            .mount(&mock)
            .await;

        let (remote_id, _remote_key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("point remote upstream at mock");

        // Local member OWNS 5.2.0 (row + stored bytes), listed at higher
        // priority than the remote.
        let (local_id, local_key, local_dir) = tdh::create_repo(&pool, "local", "maven").await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(local_id)
            .execute(&pool)
            .await
            .expect("make local member public");

        let (user_id, _username) = tdh::create_user(&pool).await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
        let local_info = tdh::make_repo_info(local_id, &local_key, &local_dir, "local", None);
        tdh::seed_artifact(
            &state,
            &pool,
            &local_info,
            local_pom_path,
            local_pom_path,
            "common",
            "5.2.0",
            "application/xml",
            bytes::Bytes::from_static(local_pom_body.as_bytes()),
            user_id,
        )
        .await;

        // Virtual repo with [local (prio 1), remote (prio 2)].
        let (virtual_id, virtual_key, _vdir) = tdh::create_repo(&pool, "virtual", "maven").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1), ($1, $3, 2)",
        )
        .bind(virtual_id)
        .bind(local_id)
        .bind(remote_id)
        .execute(&pool)
        .await
        .expect("link local (prio 1) and remote (prio 2) as virtual members");
        // #3178: the virtual byte/metadata paths filter members by CALLER using
        // `require_visible`. This fixture is about resolution order, not
        // authorization, so publish the members -- `require_visible`
        // early-returns on a public repo. (Before #3178 the fixture passed
        // with private members because the predicate fell open for any
        // authenticated caller; that fail-open is the bug.) Authorization is
        // covered by `repositories::virtual_member_authz_tests`.
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = ANY($1)")
            .bind(vec![local_id, remote_id])
            .execute(&pool)
            .await
            .expect("publish virtual members");

        let auth = tdh::make_auth(user_id, "ph-2328-user");

        // 1) The remote-only 5.3.1 must fall through to the remote member
        //    even though the local member owns 5.2.0 of the same GA.
        let remote_resp = download(
            State(state.clone()),
            Extension(Some(auth.clone())),
            Path((virtual_key.clone(), remote_pom_path.to_string())),
            HeaderMap::new(),
            Default::default(),
        )
        .await;

        // 2) The locally owned 5.2.0 must still be served by the LOCAL
        //    member (owned-GAV dependency-confusion protection retained).
        let local_resp = download(
            State(state.clone()),
            Extension(Some(auth)),
            Path((virtual_key.clone(), local_pom_path.to_string())),
            HeaderMap::new(),
            Default::default(),
        )
        .await;

        // cleanup (members cascade on repo delete).
        for id in [virtual_id, remote_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        tdh::cleanup(&pool, local_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&local_dir);

        let remote_resp =
            remote_resp.expect("virtual must serve the remote-only 5.3.1 POM, not 404 (#2328)");
        assert_eq!(
            remote_resp.status(),
            StatusCode::OK,
            "local 5.2.0 must not shadow the remote-only 5.3.1 (#2328)"
        );
        let remote_body = axum::body::to_bytes(remote_resp.into_body(), 1 << 20)
            .await
            .expect("read remote body");
        assert_eq!(
            &remote_body[..],
            remote_pom_body.as_bytes(),
            "5.3.1 must stream the upstream POM bytes (#2328)"
        );

        let local_resp = local_resp.expect("virtual must serve the locally owned 5.2.0 POM");
        assert_eq!(
            local_resp.status(),
            StatusCode::OK,
            "locally owned 5.2.0 must still resolve through the virtual"
        );
        let local_body = axum::body::to_bytes(local_resp.into_body(), 1 << 20)
            .await
            .expect("read local body");
        assert_eq!(
            &local_body[..],
            local_pom_body.as_bytes(),
            "5.2.0 must come from the LOCAL member, not upstream \
             (owned-GAV protection must be retained, #2328)"
        );
    }

    /// #4124: an `mvn deploy` (the native `PUT` of a jar) into a repository
    /// with `scan_enabled` + `scan_on_upload` must start a scan, and must
    /// start none when `scan_on_upload` is off. Returns the probe scan rows.
    async fn deploy_probe_scans(on_upload: bool, budget: std::time::Duration) -> Option<i64> {
        use crate::api::handlers::test_db_helpers as tdh;
        let fx = tdh::Fixture::setup("local", "maven").await?;
        let req = tdh::put(
            format!(
                "/{}/org/example/ak/scanme/1.0.0/scanme-1.0.0.jar",
                fx.repo_key
            ),
            bytes::Bytes::from_static(b"maven jar bytes for the scan-on-upload test"),
        );
        let scans =
            tdh::native_upload_probe_scans(&fx, super::router(), req, on_upload, budget).await;
        fx.teardown().await;
        Some(scans)
    }

    #[tokio::test]
    async fn deploy_starts_scan_when_scan_on_upload_is_on_4124() {
        let Some(scans) = deploy_probe_scans(true, std::time::Duration::from_secs(30)).await else {
            return;
        };
        assert!(
            scans > 0,
            "an mvn deploy into a scan_on_upload repository must start a scan (#4124)"
        );
    }

    #[tokio::test]
    async fn deploy_starts_no_scan_when_scan_on_upload_is_off_4124() {
        let Some(scans) = deploy_probe_scans(false, std::time::Duration::from_secs(3)).await else {
            return;
        };
        assert_eq!(
            scans, 0,
            "scan_on_upload is off, so the deploy must not scan"
        );
    }

    /// #4642: `ak_artifact_uploads_total` and `ak_artifact_upload_size_bytes`
    /// were defined but never recorded, so a `/metrics` scrape had no upload
    /// series at all. An `mvn deploy` of one jar must count one upload for the
    /// repository and format, sized by the jar.
    #[test]
    fn deploy_counts_upload_metrics_4642() {
        use crate::api::handlers::test_db_helpers as tdh;
        use metrics_util::debugging::DebugValue;
        const JAR: &[u8] = b"jar bytes for the upload metrics test";
        let (repo_key, captured) = tdh::capture_metrics(|| async {
            let fx = tdh::Fixture::setup("local", "maven").await?;
            let (status, body) = tdh::send(
                fx.router_with_auth(super::router()),
                tdh::put(
                    format!(
                        "/{}/org/example/ak/metered/1.0.0/metered-1.0.0.jar",
                        fx.repo_key
                    ),
                    bytes::Bytes::from_static(JAR),
                ),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CREATED,
                "Maven PUT failed: {}",
                String::from_utf8_lossy(&body)
            );
            let key = fx.repo_key.clone();
            fx.teardown().await;
            Some(key)
        });
        let Some(repo_key) = repo_key else {
            return;
        };
        assert_eq!(
            tdh::captured_metric(
                &captured,
                "ak_artifact_uploads_total",
                &[("repository", &repo_key), ("format", "maven")],
            ),
            Some(&DebugValue::Counter(1)),
            "one deploy must count one upload (#4642); captured: {captured:?}"
        );
        match tdh::captured_metric(
            &captured,
            "ak_artifact_upload_size_bytes",
            &[("format", "maven")],
        ) {
            Some(DebugValue::Histogram(samples)) => assert_eq!(
                samples.iter().map(|s| s.into_inner()).collect::<Vec<_>>(),
                vec![JAR.len() as f64],
                "the upload histogram must record the jar size"
            ),
            other => panic!("no upload size sample recorded: {other:?}"),
        }
    }

    // ── #5664 / #5665 / #5667: SNAPSHOT alias, sidecar uploads, version metadata ──

    #[test]
    fn test_snapshot_alias_build_matches_only_the_requested_classifier_5664() {
        let dir = "com/example/shop/shop-core/1.0.0-SNAPSHOT";
        let main = format!("{dir}/shop-core-1.0.0-SNAPSHOT.jar");
        let sources = format!("{dir}/shop-core-1.0.0-SNAPSHOT-sources.jar");
        let signed = format!("{dir}/shop-core-1.0.0-SNAPSHOT.jar.asc");
        let build = |f: &str| format!("{dir}/{f}");
        let b = |ts: &str, n: u32| Some((ts.to_string(), n));

        assert_eq!(
            snapshot_alias_build(&main, &build("shop-core-1.0.0-20261101.101010-3.jar")),
            b("20261101.101010", 3)
        );
        for other in [
            "shop-core-1.0.0-20261101.101010-3-sources.jar",
            "shop-core-1.0.0-20261101.101010-3-javadoc.jar",
            "shop-core-1.0.0-20261101.101010-3.jar.asc",
            "shop-core-1.0.0-20261101.101010-3.pom",
            "shop-core-1.0.0-SNAPSHOT.jar",
            "shop-core-1.0.0-2026110.101010-3.jar",
            "shop-core-1.0.0-20261101.101010-.jar",
            "shop-core-extra-1.0.0-20261101.101010-3.jar",
        ] {
            assert_eq!(snapshot_alias_build(&main, &build(other)), None, "{other}");
        }
        assert_eq!(
            snapshot_alias_build(
                &main,
                "com/example/shop/other/1.0.0-SNAPSHOT/shop-core-1.0.0-20261101.101010-3.jar"
            ),
            None,
            "a file in another directory is not a build of this alias"
        );
        assert_eq!(
            snapshot_alias_build(
                &sources,
                &build("shop-core-1.0.0-20261101.101010-3-sources.jar")
            ),
            b("20261101.101010", 3)
        );
        assert_eq!(
            snapshot_alias_build(&sources, &build("shop-core-1.0.0-20261101.101010-3.jar")),
            None
        );
        assert_eq!(
            snapshot_alias_build(
                &signed,
                &build("shop-core-1.0.0-20261101.101010-12.jar.asc")
            ),
            b("20261101.101010", 12)
        );
    }

    #[test]
    fn test_snapshot_version_metadata_path_5667() {
        assert_eq!(
            snapshot_version_metadata_path(
                "com/example/a/1.0-SNAPSHOT/a-1.0-20260101.120000-2.jar"
            )
            .as_deref(),
            Some("com/example/a/1.0-SNAPSHOT/maven-metadata.xml")
        );
        assert_eq!(
            snapshot_version_metadata_path("com/example/a/1.0/a-1.0.jar"),
            None
        );
        assert_eq!(
            snapshot_version_metadata_path("com/example/a/1.0-SNAPSHOT/maven-metadata.xml.sha1"),
            None
        );
        assert_eq!(snapshot_version_metadata_path("a-1.0.jar"), None);
    }

    #[test]
    fn test_sidecar_digest_token_5665() {
        assert_eq!(
            sidecar_digest_token(b"ABCdef01\n").as_deref(),
            Some("abcdef01")
        );
        assert_eq!(
            sidecar_digest_token(b"abcdef01  shop-core-1.0.0.jar\n").as_deref(),
            Some("abcdef01")
        );
        assert_eq!(sidecar_digest_token(b"not-hex"), None);
        assert_eq!(sidecar_digest_token(b"   "), None);
        assert_eq!(sidecar_digest_token(&[0xff, 0xfe]), None);
    }

    fn sha1_hex(data: &[u8]) -> String {
        compute_checksum(data, ChecksumType::Sha1)
    }

    /// #5664: Maven resolver 2 uploads a build's attached classifier jars in
    /// parallel, so the `-sources`/`-javadoc` rows can be newer than the main
    /// jar's. The `-SNAPSHOT` alias of the main jar matched them through the
    /// `shop-core-1.0.0-%.jar` LIKE pattern and served the newest row, i.e.
    /// the javadoc bytes, with a `.sha1` computed over those same wrong bytes.
    /// The alias now names exactly one classifier and the newest BUILD.
    #[tokio::test]
    async fn test_snapshot_alias_never_serves_a_classifier_jar_5664() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let dir = "com/example/shop5664/shop-core/1.0.0-SNAPSHOT";
        let main1 = bytes::Bytes::from_static(b"shop-core main jar, build 1");
        let main2 = bytes::Bytes::from_static(b"shop-core main jar, build 2");
        let sources2 = bytes::Bytes::from_static(b"shop-core SOURCES jar, build 2");
        let javadoc2 = bytes::Bytes::from_static(b"shop-core JAVADOC jar, build 2");
        let sources1 = bytes::Bytes::from_static(b"shop-core SOURCES jar, build 1");
        // Main jars first, classifiers last (the order that reproduced it),
        // then a late re-deploy of an OLDER build's sources: the newest row of
        // all, but not the newest build.
        let uploads = [
            ("shop-core-1.0.0-20261101.100000-1.jar", main1.clone()),
            ("shop-core-1.0.0-20261102.100000-2.jar", main2.clone()),
            (
                "shop-core-1.0.0-20261102.100000-2-sources.jar",
                sources2.clone(),
            ),
            (
                "shop-core-1.0.0-20261102.100000-2-javadoc.jar",
                javadoc2.clone(),
            ),
            ("shop-core-1.0.0-20261101.100000-1-sources.jar", sources1),
        ];
        let mut put_statuses = Vec::new();
        for (file, body) in uploads {
            let app = fx.router_with_auth(super::router());
            let (status, _) = tdh::send(
                app,
                tdh::put(format!("/{}/{dir}/{file}", fx.repo_key), body),
            )
            .await;
            put_statuses.push((file, status));
        }
        let mut got = Vec::new();
        for leaf in [
            "shop-core-1.0.0-SNAPSHOT.jar",
            "shop-core-1.0.0-SNAPSHOT.jar.sha1",
            "shop-core-1.0.0-SNAPSHOT-sources.jar",
            "shop-core-1.0.0-SNAPSHOT-javadoc.jar",
        ] {
            let app = fx.router_with_auth(super::router());
            got.push(tdh::send(app, tdh::get(format!("/{}/{dir}/{leaf}", fx.repo_key))).await);
        }
        fx.teardown().await;

        for (file, status) in put_statuses {
            assert_eq!(status, StatusCode::CREATED, "{file}");
        }
        for (status, _) in &got {
            assert_eq!(*status, StatusCode::OK);
        }
        assert_eq!(
            &got[0].1[..],
            &main2[..],
            "the main-jar alias must serve the newest build's MAIN jar, got {:?}",
            String::from_utf8_lossy(&got[0].1)
        );
        assert_eq!(
            String::from_utf8_lossy(&got[1].1).trim(),
            sha1_hex(&main2),
            "the alias .sha1 must describe the main jar"
        );
        assert_eq!(&got[2].1[..], &sources2[..], "newest build's sources");
        assert_eq!(&got[3].1[..], &javadoc2[..]);
    }

    /// #5665: a released artifact's checksum sidecars were stored with no
    /// check, so a writer could replace the `.sha1` of a jar whose own
    /// re-upload answers 409, and the hosted repository served the forged
    /// value. A sidecar of a stored artifact must name that artifact's digest
    /// (400 otherwise) and, for a release, cannot be replaced once stored
    /// (409). A normal deploy (file, then each sidecar once) is unaffected.
    #[tokio::test]
    async fn test_checksum_sidecars_follow_their_artifact_5665() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let jar_path = "com/example/shop5665/shop-core/1.0.0/shop-core-1.0.0.jar";
        let jar = bytes::Bytes::from_static(b"released shop-core 1.0.0 jar bytes");
        let good_sha1 = sha1_hex(&jar);
        let good_md5 = compute_checksum(&jar, ChecksumType::Md5);
        let forged = "0".repeat(40);
        let snap_path =
            "com/example/shop5665/shop-core/1.1.0-SNAPSHOT/shop-core-1.1.0-20261101.100000-1.jar";
        let snap = bytes::Bytes::from_static(b"snapshot shop-core jar bytes");
        let snap_sha1 = sha1_hex(&snap);

        let put = |leaf: String, body: String| {
            let app = fx.router_with_auth(super::router());
            let uri = format!("/{}/{leaf}", fx.repo_key);
            async move {
                let (status, body) = tdh::send(app, tdh::put(uri, bytes::Bytes::from(body))).await;
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };

        let mut steps: Vec<(&str, StatusCode, StatusCode, String)> = Vec::new();
        let app = fx.router_with_auth(super::router());
        let (s, _) = tdh::send(
            app,
            tdh::put(format!("/{}/{jar_path}", fx.repo_key), jar.clone()),
        )
        .await;
        steps.push((
            "deploy the release jar",
            StatusCode::CREATED,
            s,
            String::new(),
        ));
        let (s, b) = put(format!("{jar_path}.sha1"), forged.clone()).await;
        steps.push(("a .sha1 naming other bytes", StatusCode::BAD_REQUEST, s, b));
        let (s, b) = put(format!("{jar_path}.sha1"), good_sha1.clone()).await;
        steps.push(("the deploy's own .sha1", StatusCode::CREATED, s, b));
        let (s, b) = put(
            format!("{jar_path}.md5"),
            format!("{}  shop-core-1.0.0.jar\n", good_md5.to_uppercase()),
        )
        .await;
        steps.push(("a two-field upper-case .md5", StatusCode::CREATED, s, b));
        let (s, b) = put(format!("{jar_path}.sha1"), forged.clone()).await;
        steps.push(("overwriting the released .sha1", StatusCode::CONFLICT, s, b));
        let (s, b) = put(format!("{jar_path}.sha1"), good_sha1.clone()).await;
        // #5678: the same value again (a retried PUT) is idempotent.
        steps.push(("re-uploading the released .sha1", StatusCode::OK, s, b));
        let app = fx.router_with_auth(super::router());
        let (s, _) = tdh::send(
            app,
            tdh::put(format!("/{}/{jar_path}", fx.repo_key), jar.clone()),
        )
        .await;
        steps.push((
            "control: re-uploading the jar",
            StatusCode::CONFLICT,
            s,
            String::new(),
        ));

        // A SNAPSHOT file stays republishable, its sidecar too, but still
        // has to match the stored bytes.
        let app = fx.router_with_auth(super::router());
        let (s, _) = tdh::send(
            app,
            tdh::put(format!("/{}/{snap_path}", fx.repo_key), snap.clone()),
        )
        .await;
        steps.push((
            "deploy a snapshot jar",
            StatusCode::CREATED,
            s,
            String::new(),
        ));
        let (s, b) = put(format!("{snap_path}.sha1"), snap_sha1.clone()).await;
        steps.push(("snapshot .sha1", StatusCode::CREATED, s, b));
        let (s, b) = put(format!("{snap_path}.sha1"), snap_sha1.clone()).await;
        steps.push(("snapshot .sha1 redeployed", StatusCode::CREATED, s, b));
        let (s, b) = put(format!("{snap_path}.sha1"), forged.clone()).await;
        steps.push((
            "snapshot .sha1 naming other bytes",
            StatusCode::BAD_REQUEST,
            s,
            b,
        ));
        // Sidecars with no artifact row to hold them to are stored as before.
        let (s, b) = put(
            "com/example/shop5665/shop-core/maven-metadata.xml.sha1".to_string(),
            forged.clone(),
        )
        .await;
        steps.push(("metadata .sha1", StatusCode::CREATED, s, b));

        let app = fx.router_with_auth(super::router());
        let (gs, served) =
            tdh::send(app, tdh::get(format!("/{}/{jar_path}.sha1", fx.repo_key))).await;
        fx.teardown().await;

        for (what, want, got, body) in &steps {
            assert_eq!(got, want, "{what}: body={body}");
        }
        assert!(
            steps[1].3.contains("Checksum mismatch"),
            "the 400 says why: {}",
            steps[1].3
        );
        assert_eq!(gs, StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(&served).trim(),
            good_sha1,
            "the served .sha1 is the deploy's, never the forged one"
        );
    }

    /// #5776. FAILS BEFORE THE FIX: with no stored SHA-512 the deploy's own
    /// `.sha512` got 409 behind a wrong one sent before the jar, and a wrong
    /// `.sha512` after the jar was stored unchecked
    #[tokio::test]
    async fn test_sha512_sidecar_is_checked_against_the_stored_jar_5776() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let dir = "com/example/shop5776/shop-core";
        let jar_at = |version: &str| format!("{dir}/{version}/shop-core-{version}.jar");
        let jar = bytes::Bytes::from_static(b"released shop-core jar bytes 5776");
        let good = compute_checksum(&jar, ChecksumType::Sha512);
        let wrong = "0".repeat(128);
        let other = "1".repeat(128);

        let put = |path: String, body: bytes::Bytes| {
            let app = fx.router_with_auth(super::router());
            let uri = format!("/{}/{path}", fx.repo_key);
            async move {
                let (status, body) = tdh::send(app, tdh::put(uri, body)).await;
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let text = |v: &str| bytes::Bytes::from(v.to_string());

        let mut steps: Vec<(&str, StatusCode, StatusCode, String)> = Vec::new();
        let (s, b) = put(format!("{}.sha512", jar_at("1.0.0")), text(&wrong)).await;
        steps.push(("a wrong .sha512 before its jar", StatusCode::CREATED, s, b));
        let (s, b) = put(jar_at("1.0.0"), jar.clone()).await;
        steps.push(("deploy the release jar", StatusCode::CREATED, s, b));
        let (s, b) = put(format!("{}.sha512", jar_at("1.0.0")), text(&good)).await;
        steps.push(("the deploy's own .sha512", StatusCode::CREATED, s, b));
        let (s, b) = put(format!("{}.sha512", jar_at("1.0.0")), text(&good)).await;
        steps.push(("a retried .sha512", StatusCode::OK, s, b));
        let (s, b) = put(format!("{}.sha512", jar_at("1.0.0")), text(&other)).await;
        steps.push(("a different .sha512", StatusCode::CONFLICT, s, b));

        let (s, b) = put(jar_at("1.0.1"), jar.clone()).await;
        steps.push(("deploy a second release jar", StatusCode::CREATED, s, b));
        let (s, b) = put(format!("{}.sha512", jar_at("1.0.1")), text(&wrong)).await;
        let mismatch = b.clone();
        steps.push((
            "a wrong .sha512 after its jar",
            StatusCode::BAD_REQUEST,
            s,
            b,
        ));

        // Over the cap nothing is hashed, the sidecar is stored as before
        let (s, b) = put(jar_at("1.0.2"), jar.clone()).await;
        steps.push(("deploy a third release jar", StatusCode::CREATED, s, b));
        sqlx::query("UPDATE artifacts SET size_bytes = $3 WHERE repository_id = $1 AND path = $2")
            .bind(fx.repo_id)
            .bind(jar_at("1.0.2"))
            .bind(MAX_SHA512_ON_DEMAND_BYTES + 1)
            .execute(&fx.pool)
            .await
            .expect("mark the jar as over the hashing cap");
        let (s, b) = put(format!("{}.sha512", jar_at("1.0.2")), text(&wrong)).await;
        steps.push(("a .sha512 of a jar over the cap", StatusCode::CREATED, s, b));

        let app = fx.router_with_auth(super::router());
        let (gs, served) = tdh::send(
            app,
            tdh::get(format!("/{}/{}.sha512", fx.repo_key, jar_at("1.0.0"))),
        )
        .await;
        fx.teardown().await;

        for (what, want, got, body) in &steps {
            assert_eq!(got, want, "{what}: body={body}");
        }
        assert!(mismatch.contains("Checksum mismatch"), "{mismatch}");
        assert_eq!(gs, StatusCode::OK);
        assert_eq!(String::from_utf8_lossy(&served).trim(), good);
    }

    /// #5678: a released artifact's stored sidecar answered 409 even to a
    /// byte-identical retry (Maven and Gradle retry a PUT after a lost
    /// response), and a wrong sidecar uploaded BEFORE its artifact locked the
    /// release so the deploy's own correct `.sha1` got 409. Now an identical
    /// value is 200 and leaves the stored object alone, the artifact's own
    /// digest replaces a stored value that does not match it, and any other
    /// value is still 409.
    #[tokio::test]
    async fn test_released_sidecar_reupload_is_idempotent_5678() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let jar_path = "com/example/shop5678/shop-core/1.0.0/shop-core-1.0.0.jar";
        let jar = bytes::Bytes::from_static(b"released shop-core 1.0.0 jar bytes 5678");
        let good_sha1 = sha1_hex(&jar);
        let good_sha512 = compute_checksum(&jar, ChecksumType::Sha512);
        let forged = "0".repeat(40);
        let other = "1".repeat(40);

        let put = |leaf: String, body: bytes::Bytes| {
            let app = fx.router_with_auth(super::router());
            let uri = format!("/{}/{leaf}", fx.repo_key);
            async move {
                let (status, body) = tdh::send(app, tdh::put(uri, body)).await;
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let text = |v: &str| bytes::Bytes::from(v.to_string());

        let mut steps: Vec<(&str, StatusCode, StatusCode, String)> = Vec::new();
        let (s, b) = put(format!("{jar_path}.sha1"), text(&forged)).await;
        steps.push(("a wrong .sha1 before its jar", StatusCode::CREATED, s, b));
        let (s, b) = put(jar_path.to_string(), jar.clone()).await;
        steps.push(("deploy the release jar", StatusCode::CREATED, s, b));
        let (s, b) = put(format!("{jar_path}.sha1"), text(&good_sha1)).await;
        steps.push(("the deploy's own .sha1", StatusCode::CREATED, s, b));
        let (s, b) = put(
            format!("{jar_path}.sha1"),
            text(&format!(
                "{}  shop-core-1.0.0.jar\n",
                good_sha1.to_uppercase()
            )),
        )
        .await;
        steps.push(("a retried .sha1, other spelling", StatusCode::OK, s, b));
        let (s, b) = put(format!("{jar_path}.sha1"), text(&other)).await;
        steps.push(("a different .sha1", StatusCode::CONFLICT, s, b));
        let (s, b) = put(format!("{jar_path}.sha512"), text(&good_sha512)).await;
        steps.push(("the .sha512", StatusCode::CREATED, s, b));
        let (s, b) = put(format!("{jar_path}.sha512"), text(&good_sha512)).await;
        steps.push(("a retried .sha512", StatusCode::OK, s, b));
        let (s, b) = put(format!("{jar_path}.sha512"), text(&"2".repeat(128))).await;
        steps.push(("a different .sha512", StatusCode::CONFLICT, s, b));

        let app = fx.router_with_auth(super::router());
        let (gs, served) =
            tdh::send(app, tdh::get(format!("/{}/{jar_path}.sha1", fx.repo_key))).await;
        fx.teardown().await;

        for (what, want, got, body) in &steps {
            assert_eq!(got, want, "{what}: body={body}");
        }
        assert_eq!(gs, StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(&served).trim(),
            good_sha1,
            "the stored .sha1 is the deploy's, and the retry left it untouched"
        );
    }

    #[test]
    fn test_snapshot_alias_build_artifact_id_containing_version_5678() {
        let dir = "com/example/x-1.0-SNAPSHOT-y/1.0-SNAPSHOT";
        let main = format!("{dir}/x-1.0-SNAPSHOT-y-1.0-SNAPSHOT.jar");
        let sources = format!("{dir}/x-1.0-SNAPSHOT-y-1.0-SNAPSHOT-sources.jar");
        assert_eq!(
            snapshot_alias_build(
                &main,
                &format!("{dir}/x-1.0-SNAPSHOT-y-1.0-20261101.101010-4.jar")
            ),
            Some(("20261101.101010".to_string(), 4))
        );
        assert_eq!(
            snapshot_alias_build(
                &sources,
                &format!("{dir}/x-1.0-SNAPSHOT-y-1.0-20261101.101010-4-sources.jar")
            ),
            Some(("20261101.101010".to_string(), 4))
        );
        assert_eq!(
            snapshot_alias_build(
                &main,
                &format!("{dir}/x-1.0-SNAPSHOT-y-1.0-20261101.101010-4-sources.jar")
            ),
            None
        );
        // A filename that does not start with the directory's artifactId is
        // not an alias of it.
        assert_eq!(
            snapshot_alias_build(
                &format!("{dir}/other-1.0-SNAPSHOT.jar"),
                &format!("{dir}/other-1.0-20261101.101010-4.jar")
            ),
            None
        );
    }

    /// #5667: deleting the newest timestamped SNAPSHOT build left the stored
    /// version-level `maven-metadata.xml` (uploaded verbatim by `mvn deploy`)
    /// naming that build, so Maven resolved `-SNAPSHOT` to a file that now
    /// 404s. The delete now drops the stored document, the next GET
    /// regenerates it from the remaining builds, and with no build left it
    /// answers 404.
    #[tokio::test]
    async fn test_deleting_newest_snapshot_build_regenerates_version_metadata_5667() {
        use crate::api::handlers::repositories::{delete_artifact, DeleteArtifactQuery};
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::extract::{Path, Query, State};
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let dir = "com/example/shop5667/shop-core/1.0.0-SNAPSHOT";
        let b1 = "shop-core-1.0.0-20261101.100000-1";
        let b2 = "shop-core-1.0.0-20261102.100000-2";
        let jar1 = bytes::Bytes::from_static(b"build 1 jar");
        let jar2 = bytes::Bytes::from_static(b"build 2 jar");
        let pom = |n: u8| {
            bytes::Bytes::from(format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>com.example.shop5667</groupId>\
                 <artifactId>shop-core</artifactId><version>1.0.0-SNAPSHOT</version>\
                 <description>build {n}</description></project>"
            ))
        };
        let stored_meta = |ts: &str, n: u32| {
            bytes::Bytes::from(format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.example.shop5667</groupId>
  <artifactId>shop-core</artifactId>
  <version>1.0.0-SNAPSHOT</version>
  <versioning>
    <snapshot><timestamp>{ts}</timestamp><buildNumber>{n}</buildNumber></snapshot>
    <lastUpdated>{lu}</lastUpdated>
    <snapshotVersions>
      <snapshotVersion><extension>jar</extension><value>1.0.0-{ts}-{n}</value><updated>{lu}</updated></snapshotVersion>
      <snapshotVersion><extension>pom</extension><value>1.0.0-{ts}-{n}</value><updated>{lu}</updated></snapshotVersion>
    </snapshotVersions>
  </versioning>
</metadata>
"#,
                lu = ts.replace('.', "")
            ))
        };
        let meta_uri = format!("/{}/{dir}/maven-metadata.xml", fx.repo_key);
        let get = |uri: String| {
            let app = fx.router_with_auth(super::router());
            async move {
                let (s, b) = tdh::send(app, tdh::get(uri)).await;
                (s, String::from_utf8_lossy(&b).into_owned())
            }
        };

        // Two deploys, each followed by the verbatim version-level metadata
        // the deploy plugin uploads.
        let mut put_statuses = Vec::new();
        for (leaf, body) in [
            (format!("{b1}.jar"), jar1.clone()),
            (format!("{b1}.pom"), pom(1)),
            (
                "maven-metadata.xml".to_string(),
                stored_meta("20261101.100000", 1),
            ),
            (format!("{b2}.jar"), jar2.clone()),
            (format!("{b2}.pom"), pom(2)),
            (
                "maven-metadata.xml".to_string(),
                stored_meta("20261102.100000", 2),
            ),
        ] {
            let app = fx.router_with_auth(super::router());
            let (s, _) = tdh::send(
                app,
                tdh::put(format!("/{}/{dir}/{leaf}", fx.repo_key), body),
            )
            .await;
            put_statuses.push((leaf, s));
        }
        let before = get(meta_uri.clone()).await;

        let admin = tdh::admin_auth(fx.user_id, &fx.username);
        let delete = |path: String| {
            delete_artifact(
                State(fx.state.clone()),
                Extension(Some(admin.clone())),
                Path((fx.repo_key.clone(), path)),
                Query(DeleteArtifactQuery::default()),
                HeaderMap::new(),
            )
        };
        let mut deletes = Vec::new();
        for leaf in [format!("{b2}.jar"), format!("{b2}.pom")] {
            deletes.push(delete(format!("{dir}/{leaf}")).await.is_ok());
        }
        let after = get(meta_uri.clone()).await;
        // `mvn`-style resolution: the alias and the timestamped name the
        // metadata now advertises both resolve to build 1.
        let alias = get(format!(
            "/{}/{dir}/shop-core-1.0.0-SNAPSHOT.jar",
            fx.repo_key
        ))
        .await;
        let named = get(format!("/{}/{dir}/{b1}.jar", fx.repo_key)).await;

        for leaf in [format!("{b1}.jar"), format!("{b1}.pom")] {
            deletes.push(delete(format!("{dir}/{leaf}")).await.is_ok());
        }
        let emptied = get(meta_uri.clone()).await;
        fx.teardown().await;

        for (leaf, s) in put_statuses {
            assert_eq!(s, StatusCode::CREATED, "{leaf}");
        }
        assert!(deletes.iter().all(|ok| *ok), "{deletes:?}");
        assert_eq!(before.0, StatusCode::OK);
        assert!(
            before.1.contains("<buildNumber>2</buildNumber>"),
            "{}",
            before.1
        );
        assert_eq!(after.0, StatusCode::OK, "{}", after.1);
        assert!(
            after.1.contains("<timestamp>20261101.100000</timestamp>")
                && after.1.contains("<buildNumber>1</buildNumber>"),
            "the metadata must name the remaining build: {}",
            after.1
        );
        assert!(
            !after.1.contains("20261102.100000"),
            "the deleted build must no longer be advertised: {}",
            after.1
        );
        assert_eq!(alias.0, StatusCode::OK);
        assert_eq!(alias.1.as_bytes(), &jar1[..]);
        assert_eq!(named.0, StatusCode::OK);
        assert_eq!(named.1.as_bytes(), &jar1[..]);
        assert_eq!(
            emptied.0,
            StatusCode::NOT_FOUND,
            "no build left, no metadata: {}",
            emptied.1
        );
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod remote_skip_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    // Remote (proxy) repos never persist rows in `artifacts` (the proxy cache
    // writes to the package catalog + filesystem only, #1278), so serve_artifact
    // must skip the artifacts-table lookup for them. Proof: seed an `artifacts`
    // row for a REMOTE repo, then GET it with no proxy service configured. The
    // pre-fix code consulted the table and served the seeded row (200); the fix
    // skips the lookup and falls through to a not-found (non-200).
    #[tokio::test]
    async fn test_serve_artifact_remote_skips_artifacts_lookup() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let repo = fx.repo_info("remote", Some("https://upstream.example.test"));
        let path = "com/example/lib/1.0/lib-1.0.jar";
        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &repo,
            "pr2-remote-skip",
            path,
            "lib",
            "1.0",
            "application/java-archive",
            bytes::Bytes::from_static(b"seeded"),
            fx.user_id,
        )
        .await;
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(app, tdh::get(format!("/{}/{}", fx.repo_key, path))).await;
        assert_ne!(
            status,
            axum::http::StatusCode::OK,
            "Remote repo must not serve rows from the artifacts table; the lookup should be skipped"
        );
        fx.teardown().await;
    }

    /// A hosted member has 1.8 and 2.0, another member has 1.9. With 2.0 on
    /// hold the merged index still names 2.0 as `latest` and `release`, not the
    /// other member's 1.9; the hosted repository's own index leaves 2.0 out.
    /// `free`, without a hold, is the control. Each index is read once, so the
    /// metadata caches cannot hide a difference.
    #[tokio::test]
    async fn virtual_index_does_not_hand_a_held_latest_to_another_member() {
        let Some(fx) = tdh::Fixture::setup("virtual", "maven").await else {
            return;
        };
        let mut members = Vec::new();
        for (priority, versions) in [(1, ["1.8", "2.0"].as_slice()), (2, ["1.9"].as_slice())] {
            let (id, key, dir) = tdh::create_repo(&fx.pool, "local", "maven").await;
            tdh::publish_repo(&fx.pool, id).await;
            tdh::link_virtual_member(&fx.pool, fx.repo_id, id, priority).await;
            let repo = tdh::make_repo_info(id, &key, &dir, "local", None);
            for artifact in ["held", "free"] {
                for version in versions {
                    let path = format!("com/acme/{artifact}/{version}/{artifact}-{version}.jar");
                    let row = tdh::seed_artifact(
                        &fx.state,
                        &fx.pool,
                        &repo,
                        &format!("held-merge/{path}"),
                        &path,
                        artifact,
                        version,
                        "application/java-archive",
                        bytes::Bytes::from_static(b"seeded"),
                        fx.user_id,
                    )
                    .await;
                    sqlx::query(
                        "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
                         VALUES ($1, 'maven', $2)",
                    )
                    .bind(row)
                    .bind(serde_json::json!({
                        "groupId": "com.acme", "artifactId": artifact, "version": version,
                    }))
                    .execute(&fx.pool)
                    .await
                    .expect("seed Maven metadata");
                    if artifact == "held" && *version == "2.0" {
                        crate::services::quarantine_service::quarantine_now(&fx.pool, row, None)
                            .await
                            .expect("hold the version");
                    }
                }
            }
            members.push((id, key, dir));
        }
        let mut seen = Vec::new();
        for repo_key in [&fx.repo_key, &members[0].1] {
            for artifact in ["held", "free"] {
                let uri = format!("/{repo_key}/com/acme/{artifact}/maven-metadata.xml");
                let (_, body) =
                    tdh::send(fx.router_with_auth(super::router()), tdh::get(uri)).await;
                let body = String::from_utf8_lossy(&body).into_owned();
                seen.push(
                    [
                        "<latest>2.0</latest>",
                        "<release>2.0</release>",
                        "<version>2.0</version>",
                        "<version>1.9</version>",
                        "<version>1.8</version>",
                    ]
                    .map(|element| body.contains(element)),
                );
            }
        }
        for (id, _, dir) in &members {
            tdh::cleanup_member_repo(&fx.pool, *id, dir).await;
        }
        fx.teardown().await;

        assert_eq!(seen[0], [true; 5], "virtual, 2.0 on hold");
        assert_eq!(seen[1], [true; 5], "virtual, no hold");
        assert_eq!(
            seen[2],
            [false, false, false, false, true],
            "hosted, 2.0 on hold"
        );
        assert_eq!(seen[3], [true, true, true, false, true], "hosted, no hold");
    }

    /// Which versions the generated index leaves out for a hold, decided by the
    /// path of the held file: a main file or a POM takes its release out, also
    /// when that row has no Maven metadata; a classifier file does not; and a
    /// SNAPSHOT stays while one of its files can be downloaded.
    #[tokio::test]
    async fn generated_index_leaves_out_held_versions_by_path() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        // (artifact, version, file suffix, has Maven metadata, held)
        let files = [
            ("mixed", "1.0", "1.0.jar", true, false),
            ("mixed", "2.0", "2.0.pom", true, false),
            ("mixed", "2.0", "2.0.jar", false, true),
            ("classified", "1.0", "1.0.jar", true, false),
            ("classified", "1.0", "1.0-sources.jar", true, true),
            (
                "snap",
                "1.0-SNAPSHOT",
                "1.0-20260101.000000-1.jar",
                true,
                true,
            ),
            (
                "snap",
                "1.0-SNAPSHOT",
                "1.0-20260102.000000-2.jar",
                true,
                false,
            ),
            (
                "snap",
                "2.0-SNAPSHOT",
                "2.0-20260101.000000-1.jar",
                true,
                true,
            ),
            ("allheld", "1.0", "1.0.jar", true, true),
            ("allheld", "2.0", "2.0.jar", true, true),
        ];
        for (artifact, version, suffix, described, held) in files {
            let path = format!("com/acme/{artifact}/{version}/{artifact}-{suffix}");
            let id = tdh::seed_artifact(
                &fx.state,
                &fx.pool,
                &fx.repo_info("local", None),
                &format!("held-index/{path}"),
                &path,
                if described { artifact } else { suffix },
                version,
                "application/java-archive",
                bytes::Bytes::from_static(b"seeded"),
                fx.user_id,
            )
            .await;
            if described {
                sqlx::query(
                    "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
                     VALUES ($1, 'maven', $2)",
                )
                .bind(id)
                .bind(serde_json::json!({
                    "groupId": "com.acme", "artifactId": artifact, "version": version,
                }))
                .execute(&fx.pool)
                .await
                .expect("seed Maven metadata");
            }
            if held {
                // On this row alone: an administrator's hold covers the whole release.
                sqlx::query(
                    "UPDATE artifacts SET quarantine_status = 'quarantined', \
                     quarantine_until = NULL WHERE id = $1",
                )
                .bind(id)
                .execute(&fx.pool)
                .await
                .expect("hold the file");
            }
        }
        let artifacts = ["mixed", "classified", "snap", "allheld"];
        let listed = || async {
            let mut out = Vec::new();
            for artifact in artifacts {
                let entry =
                    super::load_maven_metadata_entry(&fx.pool, fx.repo_id, "com.acme", artifact)
                        .await
                        .expect("load the version list");
                let mut versions = entry.versions.clone();
                versions.retain(|version| !entry.held.contains(version));
                versions.sort();
                out.push(versions);
            }
            out
        };
        let held = listed().await;
        // No uploaded document here: with every version held there is no index.
        let index = format!("/{}/com/acme/allheld/maven-metadata.xml", fx.repo_key);
        let (index_status, index_body) =
            tdh::send(fx.router_with_auth(super::router()), tdh::get(index)).await;
        sqlx::query("UPDATE artifacts SET quarantine_status = 'released' WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("release every file");
        let released = listed().await;
        fx.teardown().await;

        let none: Vec<&str> = Vec::new();
        assert_eq!(held[0], ["1.0"], "mixed");
        assert_eq!(held[1], ["1.0"], "classified");
        assert_eq!(held[2], ["1.0-SNAPSHOT"], "snap");
        assert_eq!(held[3], none, "allheld");
        assert_eq!(index_status, axum::http::StatusCode::NOT_FOUND);
        assert!(!String::from_utf8_lossy(&index_body).contains("<version>"));
        assert_eq!(released[0], ["1.0", "2.0"], "mixed, released");
        assert_eq!(released[1], ["1.0"], "classified, released");
        assert_eq!(
            released[2],
            ["1.0-SNAPSHOT", "2.0-SNAPSHOT"],
            "snap, released"
        );
        assert_eq!(released[3], ["1.0", "2.0"], "allheld, released");
    }

    // Hosted repos still resolve the `-SNAPSHOT` alias to the timestamped file
    // Maven actually deploys. Seed the timestamped artifact, request the
    // `-SNAPSHOT` alias, and assert serve_artifact resolves + streams it. This
    // exercises the SNAPSHOT-resolution branch that the Remote skip wraps.
    #[tokio::test]
    async fn test_serve_artifact_snapshot_alias_resolves_and_serves() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let repo = fx.repo_info("local", None);
        let stored = "com/example/lib/1.0-SNAPSHOT/lib-1.0-20260101.120000-1.jar";
        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &repo,
            "pr2-snapshot-key",
            stored,
            "lib",
            "1.0-SNAPSHOT",
            "application/java-archive",
            bytes::Bytes::from_static(b"snap-bytes"),
            fx.user_id,
        )
        .await;
        let alias = "com/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar";
        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(app, tdh::get(format!("/{}/{}", fx.repo_key, alias))).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(&body[..], b"snap-bytes");
        fx.teardown().await;
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod maven_prefix_reserved_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    // #1547 (regression, hosted path preserved): a Hosted repo may still serve
    // a checksum sidecar stored under the reserved `maven/` prefix. PUT a
    // `.sha1` sidecar (which the upload handler stores at `maven/{path}`), then
    // GET it and assert the stored bytes are returned. This exercises the
    // eligibility-gated stored-sidecar lookup in `download`.
    #[tokio::test]
    async fn test_hosted_serves_stored_maven_checksum_sidecar() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let path = "com/example/lib/1.0/lib-1.0.jar.sha1";
        let sha1 = "0123456789abcdef0123456789abcdef01234567";
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::put(
                format!("/{}/{}", fx.repo_key, path),
                bytes::Bytes::from(sha1),
            ),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::CREATED,
            "sidecar PUT stored"
        );

        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(app, tdh::get(format!("/{}/{}", fx.repo_key, path))).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(&body[..], sha1.as_bytes());
        // The reserved prefix is legitimately populated for a Hosted repo.
        assert!(
            fx.storage_dir.join("maven").exists(),
            "hosted checksum sidecar must live under the maven/ prefix"
        );
        fx.teardown().await;
    }

    // #1547 (fix): a Remote proxy repo must NOT touch the reserved `maven/`
    // prefix when a Maven/Gradle client probes for a checksum sidecar. With no
    // proxy service configured the request 404s, and crucially no `maven/`
    // directory hierarchy is materialised — proxy content belongs under
    // `proxy-cache/`, never `maven/`.
    #[tokio::test]
    async fn test_remote_checksum_probe_leaves_maven_prefix_untouched() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let path = "com/example/lib/1.0/lib-1.0.jar.sha1";
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(app, tdh::get(format!("/{}/{}", fx.repo_key, path))).await;
        assert_ne!(
            status,
            axum::http::StatusCode::OK,
            "remote repo has no proxy service; checksum request must not succeed"
        );
        assert!(
            !fx.storage_dir.join("maven").exists(),
            "remote proxy checksum probe must not create anything under maven/ (#1547)"
        );
        fx.teardown().await;
    }

    #[test]
    fn test_maven_metadata_object_path_maps_group_dots_to_slashes() {
        assert_eq!(
            super::maven_metadata_object_path("com.example.del", "demo-lib"),
            "com/example/del/demo-lib/maven-metadata.xml"
        );
        // Single-segment group id.
        assert_eq!(
            super::maven_metadata_object_path("acme", "widget"),
            "acme/widget/maven-metadata.xml"
        );
    }

    /// #2845 regression. `mvn deploy` uploads a verbatim `maven-metadata.xml`.
    /// When a version is deleted, that stored document is stale and keeps
    /// advertising the removed version, and the GET regenerates the version
    /// list from the live (non-deleted) rows instead.
    #[tokio::test]
    async fn test_delete_clears_stored_metadata_so_version_disappears() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };

        let router = fx.router_with_auth(super::router());
        let pom = |v: &str| {
            bytes::Bytes::from(format!(
                r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.del</groupId>
  <artifactId>demo</artifactId>
  <version>{v}</version>
</project>"#
            ))
        };

        // Publish two release versions (each creates an artifacts row).
        for v in ["1.0.0", "2.0.0"] {
            let path = format!("com/example/del/demo/{v}/demo-{v}.pom");
            let (status, body) = tdh::send(
                router.clone(),
                tdh::put(format!("/{}/{}", fx.repo_key, path), pom(v)),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CREATED,
                "publish {v} must succeed; body={}",
                String::from_utf8_lossy(&body)
            );
        }

        // Publish the verbatim group/artifact maven-metadata.xml listing both,
        // exactly as the Maven deploy plugin does.
        let meta_path = "com/example/del/demo/maven-metadata.xml";
        let stored_meta = bytes::Bytes::from_static(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.example.del</groupId>
  <artifactId>demo</artifactId>
  <versioning>
    <latest>2.0.0</latest>
    <release>2.0.0</release>
    <versions>
      <version>1.0.0</version>
      <version>2.0.0</version>
    </versions>
    <lastUpdated>20260101000000</lastUpdated>
  </versioning>
</metadata>"#,
        );
        let (status, _) = tdh::send(
            router.clone(),
            tdh::put(format!("/{}/{}", fx.repo_key, meta_path), stored_meta),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "metadata upload must succeed");

        let meta_url = format!("/{}/{}", fx.repo_key, meta_path);
        let get_meta = |r: axum::Router, url: String| async move {
            let (status, body) = tdh::send(r, tdh::get(url)).await;
            (status, String::from_utf8(body.to_vec()).expect("utf-8"))
        };

        // Baseline: both versions are listed.
        let (status, xml) = get_meta(router.clone(), meta_url.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            xml.contains("<version>1.0.0</version>"),
            "baseline lists 1.0.0"
        );
        assert!(
            xml.contains("<version>2.0.0</version>"),
            "baseline lists 2.0.0"
        );

        // Soft-delete version 2.0.0 (the DB effect of the web-UI delete).
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true WHERE repository_id = $1 AND version = $2",
        )
        .bind(fx.repo_id)
        .bind("2.0.0")
        .execute(&fx.pool)
        .await
        .expect("soft-delete 2.0.0");

        // Clear the stored document and the caches, as the delete handler does.
        let repo_info = fx.repo_info("local", None);
        let storage = fx
            .state
            .storage_for_repo(&repo_info.storage_location())
            .expect("storage");
        let stored_key = format!("maven/{meta_path}");
        assert!(
            storage.exists(&stored_key).await.unwrap_or(false),
            "the uploaded document is stored"
        );
        super::clear_stored_maven_metadata(
            &fx.state,
            fx.repo_id,
            &repo_info.storage_backend,
            &repo_info.storage_location(),
            "com.example.del",
            "demo",
        )
        .await;
        super::invalidate_maven_caches_after_delete(
            &fx.pool,
            fx.repo_id,
            &[("com.example.del".to_string(), "demo".to_string())],
        )
        .await;

        assert!(
            !storage.exists(&stored_key).await.unwrap_or(true),
            "the delete clears the stored document"
        );
        // The served metadata is regenerated from the live rows: 2.0.0 is
        // gone and latest/release fall back to 1.0.0.
        let (status, xml_fixed) = get_meta(router.clone(), meta_url.clone()).await;
        assert_eq!(status, StatusCode::OK, "metadata still served after delete");
        assert!(
            xml_fixed.contains("<version>1.0.0</version>"),
            "surviving version 1.0.0 still listed"
        );
        assert!(
            !xml_fixed.contains("<version>2.0.0</version>"),
            "deleted version 2.0.0 must no longer be advertised (#2845); got: {xml_fixed}"
        );
        assert!(
            xml_fixed.contains("<latest>1.0.0</latest>"),
            "latest updated to surviving version"
        );
        assert!(
            xml_fixed.contains("<release>1.0.0</release>"),
            "release updated to surviving version"
        );

        // Delete the last remaining version too: metadata now has no versions
        // and 404s (empty-metadata handling), instead of serving a stale list.
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true WHERE repository_id = $1 AND version = $2",
        )
        .bind(fx.repo_id)
        .bind("1.0.0")
        .execute(&fx.pool)
        .await
        .expect("soft-delete 1.0.0");
        super::clear_stored_maven_metadata(
            &fx.state,
            fx.repo_id,
            &repo_info.storage_backend,
            &repo_info.storage_location(),
            "com.example.del",
            "demo",
        )
        .await;
        super::invalidate_maven_caches_after_delete(
            &fx.pool,
            fx.repo_id,
            &[("com.example.del".to_string(), "demo".to_string())],
        )
        .await;
        let (status, _) = get_meta(router.clone(), meta_url.clone()).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "with every version deleted the metadata must not resurrect a stale list"
        );

        fx.teardown().await;
    }
}

/// #840: a Remote member's upstream filter keeps a Maven virtual from ever
/// contacting that member's upstream for a path the filter refuses. The
/// reporter's shape: a virtual over a main remote and a fringe remote that
/// hosts a handful of groups; with the fringe one down, every
/// `maven-metadata.xml` merge waited on it until the upstream timeout.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod upstream_filter_virtual_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::upstream_filter::{save_upstream_filter, UpstreamFilter};
    use axum::http::StatusCode;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn metadata_xml(group: &str, artifact: &str, version: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata>\
             <groupId>{group}</groupId><artifactId>{artifact}</artifactId>\
             <versioning><latest>{version}</latest><release>{version}</release>\
             <versions><version>{version}</version></versions>\
             <lastUpdated>20260101000000</lastUpdated></versioning></metadata>"
        )
    }

    /// Requests `mock` received whose path starts with `/prefix`.
    async fn hits(mock: &MockServer, prefix: &str) -> usize {
        mock.received_requests()
            .await
            .expect("request recording enabled")
            .iter()
            .filter(|r| r.url.path().starts_with(prefix))
            .count()
    }

    #[tokio::test]
    async fn virtual_never_contacts_a_member_whose_upstream_filter_refuses_the_path_840() {
        let Some(fx) = tdh::Fixture::setup("virtual", "maven").await else {
            return;
        };

        // Main remote: has org.acme metadata, nothing else (wiremock 404s).
        let main = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/org/acme/lib/maven-metadata\.xml$"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(metadata_xml("org.acme", "lib", "1.0")),
            )
            .mount(&main)
            .await;

        // Fringe remote: would answer EVERYTHING (so any request that leaks
        // through the filter changes the result), but only `com/fringe/` is
        // admitted by its filter.
        let fringe = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"maven-metadata\.xml$"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(metadata_xml("org.acme", "lib", "9.9")),
            )
            .mount(&fringe)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"\.jar$"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"fringe-jar".to_vec()))
            .mount(&fringe)
            .await;

        let (main_id, _, main_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", &main.uri(), 1).await;
        let (fringe_id, fringe_key, fringe_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", &fringe.uri(), 2).await;
        save_upstream_filter(
            &fx.pool,
            fringe_id,
            &UpstreamFilter {
                include_patterns: vec!["^com/fringe/".to_string()],
                exclude_patterns: vec![],
            },
        )
        .await
        .expect("save fringe upstream filter");

        let storage = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage, proxy);
        let app = || {
            tdh::router_with_auth(
                super::router(),
                state.clone(),
                tdh::admin_auth(fx.user_id, &fx.username),
            )
        };
        let get = |path: String| tdh::send(app(), tdh::get(path));

        // 1. The metadata merge: served from `main` alone.
        let (meta_status, meta_body) =
            get(format!("/{}/org/acme/lib/maven-metadata.xml", fx.repo_key)).await;
        // 2. A jar `main` does not have: the fringe member is skipped, so 404.
        let (jar_status, _) = get(format!("/{}/org/acme/lib/1.0/lib-1.0.jar", fx.repo_key)).await;
        // 3. The same refusal on the fringe remote addressed directly.
        let (direct_status, _) = get(format!("/{fringe_key}/org/acme/lib/1.0/lib-1.0.jar")).await;
        let fringe_hits_refused = hits(&fringe, "/org/").await;
        let main_hits = hits(&main, "/org/acme/lib/maven-metadata.xml").await;
        // 4. A path the filter admits still reaches the fringe upstream.
        let (admitted_status, admitted_body) =
            get(format!("/{}/com/fringe/x/1.0/x-1.0.jar", fx.repo_key)).await;
        let fringe_hits_admitted = hits(&fringe, "/com/fringe/x/1.0/x-1.0.jar").await;

        tdh::cleanup_member_repo(&fx.pool, main_id, &main_dir).await;
        tdh::cleanup_member_repo(&fx.pool, fringe_id, &fringe_dir).await;
        fx.teardown().await;

        let meta = String::from_utf8_lossy(&meta_body);
        assert_eq!(meta_status, StatusCode::OK, "{meta}");
        assert!(meta.contains("<version>1.0</version>"), "{meta}");
        assert!(
            !meta.contains("9.9"),
            "the fringe member's metadata must not be merged: {meta}"
        );
        assert!(main_hits >= 1, "the main member serves the merge");
        assert_eq!(jar_status, StatusCode::NOT_FOUND);
        assert_eq!(direct_status, StatusCode::NOT_FOUND);
        assert_eq!(
            fringe_hits_refused, 0,
            "the fringe upstream must receive zero requests for paths its filter refuses"
        );
        assert_eq!(admitted_status, StatusCode::OK);
        assert_eq!(&admitted_body[..], b"fringe-jar");
        assert!(
            fringe_hits_admitted >= 1,
            "an admitted path still reaches the fringe upstream"
        );
    }

    /// #5282: a cache-only first member is skipped for a path it does not hold
    /// exactly like a filtered one: its upstream receives nothing and the
    /// second member answers.
    #[tokio::test]
    async fn virtual_resolves_a_miss_from_the_next_member_when_the_first_is_cache_only_5282() {
        let Some(fx) = tdh::Fixture::setup("virtual", "maven").await else {
            return;
        };
        let offline = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"offline-jar".to_vec()))
            .expect(0)
            .mount(&offline)
            .await;
        let online = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"\.jar$"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"online-jar".to_vec()))
            .mount(&online)
            .await;
        let (offline_id, _, offline_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", &offline.uri(), 1).await;
        let (online_id, _, online_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", &online.uri(), 2).await;
        crate::services::upstream_mode::save_upstream_mode(
            &fx.pool,
            offline_id,
            crate::services::upstream_mode::UpstreamMode::CacheOnly,
        )
        .await
        .expect("store cache_only");

        let storage = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage, proxy);
        let app = tdh::router_with_auth(
            super::router(),
            state,
            tdh::admin_auth(fx.user_id, &fx.username),
        );
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/org/acme/lib/1.0/lib-1.0.jar", fx.repo_key)),
        )
        .await;
        let offline_hits = hits(&offline, "/").await;

        tdh::cleanup_member_repo(&fx.pool, offline_id, &offline_dir).await;
        tdh::cleanup_member_repo(&fx.pool, online_id, &online_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(&body[..], b"online-jar");
        assert_eq!(
            offline_hits, 0,
            "the cache-only member's upstream is never contacted"
        );
    }
}

/// #4100: scan-on-proxy for Maven (and Gradle, which rides the Maven route)
/// package archives, Remote and Virtual.
#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod scan_on_proxy_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::scanner_service::ExpectedComponent;
    use wiremock::matchers::{method, path as wpath};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const GROUP: &str = "com.acme";
    const JAR: &str = "com/acme/widget/1.0/widget-1.0.jar";

    fn jar(artifact: &str, version: &str) -> Vec<u8> {
        tdh::maven_jar_fixture(GROUP, artifact, version)
    }

    async fn seed_verdict(pool: &PgPool, bytes: &[u8], repo_id: Uuid, vulnerable: bool) -> String {
        tdh::seed_proxy_verdict(pool, bytes, repo_id, vulnerable).await
    }

    async fn drop_verdicts(pool: &PgPool, digests: &[String]) {
        tdh::drop_proxy_verdicts(pool, digests).await
    }

    async fn recorded(pool: &PgPool, repo_id: Uuid, path: &str) -> i64 {
        tdh::proxy_downloads_recorded(pool, repo_id, path).await
    }

    async fn mount(server: &MockServer, route: &str, body: Vec<u8>, times: u64) {
        Mock::given(method("GET"))
            .and(wpath(format!("/{route}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .expect(times)
            .mount(server)
            .await;
    }

    async fn pull(
        state: &SharedState,
        repo_key: &str,
        route: &str,
    ) -> (StatusCode, Bytes, HeaderMap) {
        tdh::send_with_headers(
            tdh::router_anon(super::router(), state.clone()),
            tdh::get(format!("/{repo_key}/{route}")),
        )
        .await
    }

    /// #5504: a scanning Remote member whose upstream fails is unavailable,
    /// not a miss. Its error comes from the scanned serve, not the proxy
    /// error mapping, and used to lose that classification, so a virtual
    /// whose failing member scans still answered 404. A permanent 4xx from
    /// the same member is still a miss.
    #[tokio::test]
    async fn scanning_member_5xx_answers_503_and_4xx_answers_404_5504() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut got = Vec::new();
        for broken in [503u16, 429, 403] {
            let rig = tdh::MissAndBrokenVirtual::new(&pool, "maven", broken).await;
            tdh::enable_proxy_scan(&pool, rig.repo_ids[2], "fail_open").await;
            let dir = std::env::temp_dir().join(format!("mvnscan5504-{}", rig.virtual_key));
            std::fs::create_dir_all(&dir).expect("create scratch dir");
            let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
            let state = tdh::build_state_with_proxy(pool.clone(), dir.to_str().unwrap(), proxy);
            let (status, _, _) = pull(&state, &rig.virtual_key, JAR).await;
            got.push((broken, status));
            rig.cleanup(&pool).await;
            let _ = std::fs::remove_dir_all(&dir);
        }
        assert_eq!(
            got,
            vec![
                (503, StatusCode::SERVICE_UNAVAILABLE),
                (429, StatusCode::SERVICE_UNAVAILABLE),
                (403, StatusCode::NOT_FOUND),
            ]
        );
    }

    #[test]
    fn scan_targets_are_package_archives_only() {
        let target = maven_scan_target(JAR).expect("a release jar is scanned");
        assert_eq!(target.path, JAR);
        assert_eq!(
            target.coordinate.unwrap(),
            JvmArchiveCoordinate {
                group_id: GROUP.into(),
                artifact_id: "widget".into(),
                version: "1.0".into(),
            }
        );
        for scanned in [
            "com/acme/widget/1.0/widget-1.0.war",
            "com/acme/widget/1.0/widget-1.0.ear",
            "com/acme/widget/1.0/widget-1.0-tests.jar",
            "com/acme/widget/1.0/widget-1.0-linux-x86_64.jar",
            "com/acme/widget/1.0/widget-1.0.JAR",
            "com/acme/widget/1.0/widget-1.0.Jar",
        ] {
            assert!(maven_scan_target(scanned).is_some(), "{scanned}");
        }
        // Every spelling that reaches the jar's cache entry is classified on
        // that entry's key (the trailing-slash alias of a refused jar used to
        // stream it unscanned).
        for alias in [
            "com/acme/widget/1.0/widget-1.0.jar/",
            "/com/acme/widget/1.0/widget-1.0.jar//",
        ] {
            let target = maven_scan_target(alias).expect(alias);
            assert_eq!(target.path, JAR, "{alias}");
            assert!(target.coordinate.is_some(), "{alias}");
        }
        // Non-canonical archive names are still scanned; they just carry no
        // coordinate to pin.
        for unparsed in [
            "com/acme/widget/1.0/other-1.0.jar",
            "widget/widget-1.0.jar",
            "widget-1.0.war",
        ] {
            let target = maven_scan_target(unparsed).expect(unparsed);
            assert!(target.coordinate.is_none(), "{unparsed}");
        }
        // A timestamped SNAPSHOT is the base SNAPSHOT coordinate, which is
        // what its own pom.properties declares.
        assert_eq!(
            maven_scan_target("com/acme/widget/1.0-SNAPSHOT/widget-1.0-20260101.120000-1.jar")
                .unwrap()
                .coordinate
                .unwrap()
                .version,
            "1.0-SNAPSHOT"
        );
        for passthrough in [
            "com/acme/widget/1.0/widget-1.0.pom",
            "com/acme/widget/1.0/widget-1.0.module",
            "com/acme/widget/1.0/widget-1.0.jar.asc",
            "com/acme/widget/1.0/widget-1.0.jar.sha1",
            "com/acme/widget/1.0/widget-1.0.jar.md5",
            "com/acme/widget/1.0/widget-1.0-sources.jar",
            "com/acme/widget/1.0/widget-1.0-javadoc.jar",
            "com/acme/widget/1.0/widget-1.0-SOURCES.JAR",
            "com/acme/widget/1.0/widget-1.0.POM",
            "com/acme/widget/1.0/widget-1.0.jar.SHA256",
            "com/acme/widget/1.0/widget-1.0.jar.sha512",
            "com/acme/widget/1.0/widget-1.0.jar.sig",
            "com/acme/widget/maven-metadata.xml",
            "com/acme/widget/maven-metadata-central.xml",
        ] {
            assert!(maven_scan_target(passthrough).is_none(), "{passthrough}");
        }
        // Everything outside the allowlist is scanned, with a pin only for a
        // jar/war/ear that names a coordinate.
        for unknown in [
            "com/acme/widget/1.0/widget-1.0.aar",
            "com/acme/widget/1.0/widget-1.0.klib",
            "com/acme/widget/1.0/widget-1.0.tar.gz",
            "com/acme/widget/1.0/widget-1.0.jar.bak",
            "com/acme/widget/1.0/",
        ] {
            let target = maven_scan_target(unknown).expect(unknown);
            assert!(target.coordinate.is_none(), "{unknown}");
        }
    }

    /// Spellings the upstream could read as a different file than the one
    /// classified and cached are refused outright.
    #[test]
    fn ambiguous_proxy_paths_are_rejected() {
        for bad in [
            "com/acme/widget/1.0/widget-1.0.jar?x",
            "com/acme/widget/1.0/widget-1.0.jar#x",
            "com/acme/widget/1.0/widget-1.0.jar;jsessionid=x",
            "com/acme/widget/1.0/widget-1.0.jar.",
            "com/acme/widget/1.0/widget-1.0.jar./",
            "com/acme/widget/1.0/widget-1.0.ja\tr",
            "com/acme/widget/1.0/widget-1.0.ja\nr",
            "com/acme/widget/1.0/widget-1.0.ja\rr",
            "com/acme/widget/1.0/widget-1.0.ja\u{7f}r",
            "com/acme/widget/1.0/widget-1.0.ja\u{1}r",
            "com/acme/widget/1.0/widget 1.0.jar",
            "com/acme/widget/1.0/widget-1.0.ja%72",
            "com/acme/widget/1.0/widget-1.0.jar/x.pom",
            "com/acme/widget/1.0/widget-1.0.JAR/maven-metadata.xml",
            "com/acme/widget/1.0/widget-1.0.war/a/b.sha1",
        ] {
            let resp = reject_ambiguous_proxy_path(bad).expect_err(bad);
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
        for ok in [
            JAR,
            "com/acme/widget/maven-metadata.xml",
            "com/acme/widget/1.0/",
            "com/acme/widget/1.0/widget-1.0.jar.sha1",
            "com/acme/widget/1.0/widget-1.0-sources.jar",
            // A scanned final segment under an archive name is not a bypass:
            // the gate scans whatever bytes it gets.
            "com/acme/widget/1.0/widget-1.0.jar/inner.jar",
        ] {
            assert!(reject_ambiguous_proxy_path(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn identity_is_pinned_only_when_the_archive_agrees() {
        use proxy_helpers::ProxyScanIdentity as Id;
        let coordinate = maven_scan_target(JAR).unwrap().coordinate.unwrap();
        let ours = Bytes::from(jar("widget", "1.0"));
        match jvm_archive_identity(Some(&coordinate), &ours) {
            Id::Established(pin) => assert_eq!(
                pin,
                ExpectedComponent::new(
                    crate::services::scanner_service::ComponentEcosystem::Maven,
                    "com.acme:widget",
                    "1.0"
                )
            ),
            _ => panic!("an agreeing pom.properties establishes the coordinate"),
        }
        // The archive is a different version of the requested artifact.
        let other = Bytes::from(jar("widget", "2.0"));
        assert!(matches!(
            jvm_archive_identity(Some(&coordinate), &other),
            Id::Unestablished
        ));
        // Not an archive at all.
        assert!(matches!(
            jvm_archive_identity(Some(&coordinate), &Bytes::from_static(b"<html>")),
            Id::Unestablished
        ));
        // A jar with no pom.properties for this coordinate (Gradle-built).
        let gradle = Bytes::from(jar("something-else", "1.0"));
        assert!(matches!(
            jvm_archive_identity(Some(&coordinate), &gradle),
            Id::NotApplicable
        ));
        assert!(matches!(
            jvm_archive_identity(None, &ours),
            Id::NotApplicable
        ));
    }

    /// Vulnerable jar: 403 `scan_blocked`, nothing recorded.
    #[tokio::test]
    async fn remote_vulnerable_jar_is_blocked() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let bytes = jar("widget", "1.0");
        mount(&server, JAR, bytes.clone(), 1).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
        let digest = seed_verdict(&fx.pool, &bytes, fx.repo_id, true).await;

        let (status, body, _) = pull(&state, &fx.repo_key, JAR).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "scan_blocked");
        assert_eq!(body["file"], "widget-1.0.jar");
        assert_eq!(recorded(&fx.pool, fx.repo_id, JAR).await, 0);

        drop_verdicts(&fx.pool, &[digest]).await;
        drop(server);
        fx.teardown().await;
    }

    /// Clean jar: served with `X-AK-Scan: clean`, the second pull reuses both
    /// the verdict and the cache (one upstream hit), and each serve records
    /// exactly one download. (Fail-open: with no live scanner on the test
    /// state, fail-closed deliberately refuses to reuse a stored clean verdict
    /// and re-scans.)
    #[tokio::test]
    async fn remote_clean_jar_is_served_and_recorded_once_per_pull() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let bytes = jar("widget", "1.0");
        mount(&server, JAR, bytes.clone(), 1).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let digest = seed_verdict(&fx.pool, &bytes, fx.repo_id, false).await;
        tdh::pin_proxy_verdict(
            &fx.pool,
            &digest,
            &crate::services::scanner_service::ExpectedComponent::new(
                crate::services::scanner_service::ComponentEcosystem::Maven,
                &format!("{GROUP}:widget"),
                "1.0",
            ),
        )
        .await;

        for pulls in 1..=2 {
            let (status, body, headers) = pull(&state, &fx.repo_key, JAR).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(&body[..], &bytes[..]);
            assert_eq!(headers["X-AK-Scan"], "clean");
            assert_eq!(headers[CONTENT_TYPE], "application/java-archive");
            assert_eq!(recorded(&fx.pool, fx.repo_id, JAR).await, pulls);
        }

        server.verify().await;
        drop_verdicts(&fx.pool, &[digest]).await;
        fx.teardown().await;
    }

    /// No verdict yet and no scanner: fail-open serves loudly pending and
    /// records once; fail-closed withholds (423) and records nothing.
    #[tokio::test]
    async fn remote_unscanned_jar_honours_fail_open_and_fail_closed() {
        for (action, expect) in [
            ("fail_open", StatusCode::OK),
            ("fail_closed", StatusCode::LOCKED),
        ] {
            let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
                return;
            };
            let server = MockServer::start().await;
            let bytes = jar("widget", "1.0");
            mount(&server, JAR, bytes.clone(), 1).await;
            let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
            tdh::enable_proxy_scan(&fx.pool, fx.repo_id, action).await;

            let (status, body, headers) = pull(&state, &fx.repo_key, JAR).await;
            assert_eq!(status, expect, "{action}");
            let served = status == StatusCode::OK;
            if served {
                assert_eq!(&body[..], &bytes[..]);
                assert_eq!(headers["X-AK-Scan"], "pending");
            }
            assert_eq!(
                recorded(&fx.pool, fx.repo_id, JAR).await,
                i64::from(served),
                "{action}"
            );
            drop(server);
            fx.teardown().await;
        }
    }

    /// The first pull of a `.json` file scans it. An image's manifest is never
    /// graded as a file, so that pull is withheld and stores no verdict, which
    /// a container repository would use for the image. An ordinary file is
    /// scanned and served.
    #[tokio::test]
    async fn remote_json_that_is_an_image_manifest_stores_no_verdict() {
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        let image = r#""schemaVersion":2,
            "config":{"mediaType":"application/vnd.oci.image.config.v1+json",
                      "digest":"sha256:cfg","size":7},
            "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip",
                       "digest":"sha256:l1","size":9}],"#;
        let ordinary = r#""config":{"name":"app"},"layers":["base"],"#;
        for (keys, wanted, verdict, runs) in [
            (ordinary, StatusCode::OK, Some("clean"), 1),
            (image, StatusCode::LOCKED, None, 0),
        ] {
            let fixture = tdh::Fixture::setup("remote", "maven").await;
            assert!(
                fixture.is_some() || std::env::var_os("CI").is_none(),
                "this CI regression requires Postgres; refusing to skip it"
            );
            let Some(fx) = fixture else {
                return;
            };
            let route = "com/acme/widget/1.0/widget-1.0.json";
            let server = MockServer::start().await;
            let bytes = format!(r#"{{{keys}"t":"{}"}}"#, Uuid::new_v4()).into_bytes();
            mount(&server, route, bytes.clone(), 1).await;
            // Points the repository at the upstream; the state has no scanner.
            let _ = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
            tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
            let (engine, scans) = VersionedCveScanner::counting(
                Some("grype-test"),
                MockCveRescan::Cataloged("left-pad", "1.3.0"),
            );
            let state = tdh::build_scan_state_with_leaf_scanners(
                &fx,
                fx.storage_dir.to_str().unwrap(),
                vec![std::sync::Arc::new(engine)],
            );

            let (status, _, _) = pull(&state, &fx.repo_key, route).await;
            let digest = proxy_helpers::sha256_hex(&Bytes::from(bytes));
            let stored: Option<String> = sqlx::query_scalar(
                "SELECT verdict FROM proxy_scan_results WHERE checksum_sha256 = $1",
            )
            .bind(&digest)
            .fetch_optional(&fx.pool)
            .await
            .expect("read the stored verdict");
            drop_verdicts(&fx.pool, &[digest]).await;
            drop(server);
            fx.teardown().await;
            assert_eq!(status, wanted, "{keys}");
            assert_eq!(stored.as_deref(), verdict, "{keys}");
            assert_eq!(
                scans.load(std::sync::atomic::Ordering::SeqCst),
                runs,
                "{keys}"
            );
        }
    }

    /// A timestamped SNAPSHOT jar is gated like a release.
    #[tokio::test]
    async fn remote_snapshot_jar_is_gated() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let route = "com/acme/widget/1.0-SNAPSHOT/widget-1.0-20260101.120000-1.jar";
        let server = MockServer::start().await;
        let bytes = jar("widget", "1.0-SNAPSHOT");
        mount(&server, route, bytes.clone(), 1).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let digest = seed_verdict(&fx.pool, &bytes, fx.repo_id, true).await;

        let (status, _, _) = pull(&state, &fx.repo_key, route).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        drop_verdicts(&fx.pool, &[digest]).await;
        drop(server);
        fx.teardown().await;
    }

    /// POMs, Gradle module files, signatures, sources jars and metadata are
    /// not package archives: they pass through unchanged and unscanned even
    /// when their bytes carry a vulnerable verdict under fail-closed.
    #[tokio::test]
    async fn remote_metadata_and_companions_pass_through() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let mut digests = Vec::new();
        let routes = [
            "com/acme/widget/1.0/widget-1.0.pom",
            "com/acme/widget/1.0/widget-1.0.module",
            "com/acme/widget/1.0/widget-1.0.jar.asc",
            "com/acme/widget/1.0/widget-1.0-sources.jar",
        ];
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
        for route in routes {
            let bytes = format!("{route}-{}", Uuid::new_v4()).into_bytes();
            mount(&server, route, bytes.clone(), 1).await;
            digests.push(seed_verdict(&fx.pool, &bytes, fx.repo_id, true).await);
            let (status, body, headers) = pull(&state, &fx.repo_key, route).await;
            assert_eq!(status, StatusCode::OK, "{route}");
            assert_eq!(&body[..], &bytes[..], "{route}");
            assert!(headers.get("X-AK-Scan").is_none(), "{route} is not scanned");
        }
        let metadata = format!(
            "<metadata><groupId>{GROUP}</groupId><artifactId>widget</artifactId>\
             <versioning><versions><version>1.0</version></versions></versioning></metadata>"
        );
        mount(
            &server,
            "com/acme/widget/maven-metadata.xml",
            metadata.clone().into_bytes(),
            1,
        )
        .await;
        let (status, body, headers) =
            pull(&state, &fx.repo_key, "com/acme/widget/maven-metadata.xml").await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("<version>1.0</version>"));
        assert!(headers.get("X-AK-Scan").is_none());

        drop_verdicts(&fx.pool, &digests).await;
        drop(server);
        fx.teardown().await;
    }

    /// GHSA-qxv7-p3mq-88fv on the buffered arm: a jar whose bytes disagree
    /// with its `.sha1` sidecar is refused (502, like Cargo's cksum) and not
    /// left in the cache, so the next pull goes back upstream and is refused
    /// again rather than served from a poisoned entry.
    #[tokio::test]
    async fn remote_sidecar_mismatch_is_not_cached() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let bytes = jar("widget", "1.0");
        mount(&server, JAR, bytes.clone(), 2).await;
        // Not `expect`ed: whether the second resolution is a sidecar cache
        // hit is the proxy cache's business, not this test's.
        Mock::given(method("GET"))
            .and(wpath(format!("/{JAR}.sha1")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(b"0123456789abcdef0123456789abcdef01234567".to_vec()),
            )
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let digest = seed_verdict(&fx.pool, &bytes, fx.repo_id, false).await;

        for _ in 0..2 {
            let (status, body, _) = pull(&state, &fx.repo_key, JAR).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY);
            assert_ne!(&body[..], &bytes[..]);
            assert_eq!(recorded(&fx.pool, fx.repo_id, JAR).await, 0);
        }

        server.verify().await;
        drop_verdicts(&fx.pool, &[digest]).await;
        fx.teardown().await;
    }

    /// The over-cap fail-open arm hands the Maven half the unscanned stream:
    /// it must serve the upstream bytes through the normal streaming path.
    /// (The wrapper's over-cap decision itself is pinned by
    /// `proxy_helpers::scanned_proxy_file_tests`.)
    #[tokio::test]
    async fn oversized_fallback_streams_the_upstream_jar() {
        use proxy_helpers::ScannedProxyFile;
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let bytes = jar("widget", "1.0");
        mount(&server, JAR, bytes.clone(), 1).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let proxy = state.proxy_service.clone().expect("proxy");
        let uri = server.uri();
        let coordinate = maven_scan_target(JAR).unwrap().coordinate;
        let remote = MavenRemote {
            proxy: &proxy,
            repo_id: fx.repo_id,
            repo_key: &fx.repo_key,
            upstream_url: &uri,
        };
        let file = MavenScannedArchive::new(&remote, JAR, coordinate.as_ref());
        let req = proxy_helpers::ScannedProxyRequest {
            repo_id: fx.repo_id,
            repo_key: &fx.repo_key,
            fetch_base: &uri,
            format: RepositoryFormat::Maven,
            source_path: JAR,
            cache_path: JAR,
            filename: "widget-1.0.jar",
            action: crate::services::proxy_scan_service::ProxyScanAction::FailOpen,
            severity_gate: crate::services::proxy_scan_service::ProxySeverityGate::BlockOnAny,
            ctx: None,
        };
        let resp = file
            .serve_unscanned_stream(&state, &req)
            .await
            .expect("streams");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], &bytes[..]);
        drop(server);
        fx.teardown().await;
    }

    /// Virtual: a scanning member's vulnerable jar is blocked, a clean one is
    /// served (loudly pending under fail-open) and recorded once on the member.
    #[tokio::test]
    async fn virtual_member_scan_blocks_vulnerable_and_serves_clean() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let bad_route = "com/acme/bad/1.0/bad-1.0.jar";
        let good_route = "com/acme/good/1.0/good-1.0.jar";
        let bad = jar("bad", "1.0");
        let good = jar("good", "1.0");
        mount(&server, bad_route, bad.clone(), 1).await;
        mount(&server, good_route, good.clone(), 1).await;
        let (remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&fx.pool, "maven", &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, remote_id, "fail_open").await;
        let digest = seed_verdict(&fx.pool, &bad, remote_id, true).await;
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);

        let (status, body, _) = pull(&state, &virtual_key, bad_route).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "vulnerable member bytes");
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "scan_blocked");

        let (status, body, headers) = pull(&state, &virtual_key, good_route).await;
        assert_eq!(status, StatusCode::OK, "a clean jar still serves");
        assert_eq!(&body[..], &good[..]);
        assert_eq!(headers["X-AK-Scan"], "pending");
        assert_eq!(recorded(&fx.pool, remote_id, good_route).await, 1);
        assert_eq!(recorded(&fx.pool, remote_id, bad_route).await, 0);

        drop_verdicts(&fx.pool, &[digest]).await;
        drop(server);
        tdh::cleanup_member_repo(&fx.pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&fx.pool, virtual_id, dir.path()).await;
        fx.teardown().await;
    }

    /// Virtual with scanning off everywhere keeps the untouched resolver: a
    /// digest with a vulnerable verdict streams as before.
    #[tokio::test]
    async fn virtual_without_scanning_is_unchanged() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let bytes = jar("widget", "1.0");
        mount(&server, JAR, bytes.clone(), 1).await;
        let (remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&fx.pool, "maven", &server.uri()).await;
        let digest = seed_verdict(&fx.pool, &bytes, remote_id, true).await;
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);

        let (status, body, headers) = pull(&state, &virtual_key, JAR).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], &bytes[..]);
        assert!(headers.get("X-AK-Scan").is_none());

        drop_verdicts(&fx.pool, &[digest]).await;
        drop(server);
        tdh::cleanup_member_repo(&fx.pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&fx.pool, virtual_id, dir.path()).await;
        fx.teardown().await;
    }

    /// The cache-key aliases of a refused jar (trailing `/`, and an
    /// upper-case extension upstream serves the same bytes at) are gated too,
    /// on the direct Remote route. Before the fix the trailing-slash pull
    /// streamed the cached vulnerable body with no `X-AK-Scan`.
    #[tokio::test]
    async fn remote_archive_aliases_are_gated() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let bytes = jar("widget", "1.0");
        let upper = "com/acme/widget/1.0/widget-1.0.JAR";
        mount(&server, JAR, bytes.clone(), 1).await;
        mount(&server, upper, bytes.clone(), 1).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
        let digest = seed_verdict(&fx.pool, &bytes, fx.repo_id, true).await;

        // The refused pull caches the body under the jar's key ...
        let (status, _, _) = pull(&state, &fx.repo_key, JAR).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // ... which the trailing-slash spelling reads back.
        for route in [format!("{JAR}/"), upper.to_string()] {
            let (status, body, _) = pull(&state, &fx.repo_key, &route).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{route}");
            assert_ne!(&body[..], &bytes[..], "{route}");
        }

        drop_verdicts(&fx.pool, &[digest]).await;
        drop(server);
        fx.teardown().await;
    }

    /// The same aliases through a Virtual whose scanning member already
    /// cached (and refused) the jar.
    #[tokio::test]
    async fn virtual_archive_aliases_are_gated() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let bytes = jar("widget", "1.0");
        let upper = "com/acme/widget/1.0/widget-1.0.JAR";
        mount(&server, JAR, bytes.clone(), 1).await;
        mount(&server, upper, bytes.clone(), 1).await;
        let (remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&fx.pool, "maven", &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, remote_id, "fail_closed").await;
        let digest = seed_verdict(&fx.pool, &bytes, remote_id, true).await;
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);

        for route in [JAR.to_string(), format!("{JAR}/"), upper.to_string()] {
            let (status, body, _) = pull(&state, &virtual_key, &route).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{route}");
            assert_ne!(&body[..], &bytes[..], "{route}");
        }

        drop_verdicts(&fx.pool, &[digest]).await;
        drop(server);
        tdh::cleanup_member_repo(&fx.pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&fx.pool, virtual_id, dir.path()).await;
        fx.teardown().await;
    }

    /// A jar whose file name is not the canonical `<artifactId>-<version>`
    /// is still scanned (no identity pin) instead of streaming unscanned.
    #[tokio::test]
    async fn remote_non_canonical_archive_name_is_gated() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let route = "com/acme/widget/1.0/other-1.0.jar";
        let server = MockServer::start().await;
        let bytes = jar("widget", "1.0");
        mount(&server, route, bytes.clone(), 1).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
        let digest = seed_verdict(&fx.pool, &bytes, fx.repo_id, true).await;

        let (status, _, _) = pull(&state, &fx.repo_key, route).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        drop_verdicts(&fx.pool, &[digest]).await;
        drop(server);
        fx.teardown().await;
    }

    /// Encoded `?`/`#`, `;` path parameters and a trailing `.` are refused
    /// (400) on Remote and Virtual before any classification or fetch: each
    /// let a non-archive spelling fetch the jar's bytes unscanned.
    #[tokio::test]
    async fn ambiguous_paths_are_refused_on_remote_and_virtual() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        mount(&server, JAR, jar("widget", "1.0"), 0).await;
        let (remote_id, remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&fx.pool, "maven", &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, remote_id, "fail_closed").await;
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);

        for key in [&remote_key, &virtual_key] {
            for route in [
                format!("{JAR}%3Fx"),
                format!("{JAR}%23x"),
                format!("{JAR};jsessionid=x"),
                format!("{JAR}%3Bjsessionid=x"),
                format!("{JAR}."),
                "com/acme/widget/1.0/widget-1.0.ja%09r".to_string(),
                "com/acme/widget/1.0/widget-1.0.ja%0Ar".to_string(),
                "com/acme/widget/1.0/widget-1.0.ja%7Fr".to_string(),
                "com/acme/widget/1.0/widget%201.0.jar".to_string(),
                "com/acme/widget/1.0/widget-1.0.ja%2572".to_string(),
            ] {
                let (status, _, _) = pull(&state, key, &route).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{key} {route}");
            }
        }

        server.verify().await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&fx.pool, virtual_id, dir.path()).await;
        fx.teardown().await;
    }

    /// With scan-on-proxy on, anything outside the metadata allowlist is
    /// scanned: an unknown extension is blocked on Remote and Virtual, while
    /// an allowlisted POM still passes through unscanned.
    #[tokio::test]
    async fn unknown_extensions_are_gated_and_metadata_passes_on_remote_and_virtual() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let klib_route = "com/acme/widget/1.0/widget-1.0.klib";
        let pom_route = "com/acme/widget/1.0/widget-1.0.pom";
        let klib = format!("klib-{}", Uuid::new_v4()).into_bytes();
        let pom = format!("<project><!-- {} --></project>", Uuid::new_v4()).into_bytes();
        mount(&server, klib_route, klib.clone(), 1).await;
        mount(&server, pom_route, pom.clone(), 1).await;
        let (remote_id, remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&fx.pool, "maven", &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, remote_id, "fail_closed").await;
        let digests = vec![
            seed_verdict(&fx.pool, &klib, remote_id, true).await,
            seed_verdict(&fx.pool, &pom, remote_id, true).await,
        ];
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);

        for key in [&remote_key, &virtual_key] {
            let (status, body, _) = pull(&state, key, klib_route).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{key}");
            assert_ne!(&body[..], &klib[..], "{key}");
            let (status, body, headers) = pull(&state, key, pom_route).await;
            assert_eq!(status, StatusCode::OK, "{key}");
            assert_eq!(&body[..], &pom[..], "{key}");
            assert!(headers.get("X-AK-Scan").is_none(), "{key}");
        }

        drop_verdicts(&fx.pool, &digests).await;
        drop(server);
        tdh::cleanup_member_repo(&fx.pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&fx.pool, virtual_id, dir.path()).await;
        fx.teardown().await;
    }

    /// Record-only (#3645) on the Maven gate: a vulnerable jar is SERVED and
    /// marked `X-AK-Scan: recorded`, never blocked, on the direct Remote and
    /// through a Virtual whose own scanning is off (the member's record-only
    /// choice then decides the combined policy).
    #[tokio::test]
    async fn record_only_serves_recorded_on_remote_and_virtual() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let server = MockServer::start().await;
        let bytes = jar("widget", "1.0");
        mount(&server, JAR, bytes.clone(), 1).await;
        let (remote_id, remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&fx.pool, "maven", &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, remote_id, "record_only").await;
        let digest = seed_verdict(&fx.pool, &bytes, remote_id, true).await;
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);

        for key in [&remote_key, &virtual_key] {
            let (status, body, headers) = pull(&state, key, JAR).await;
            assert_eq!(status, StatusCode::OK, "{key}");
            assert_eq!(&body[..], &bytes[..], "{key}");
            assert_eq!(headers["X-AK-Scan"], "recorded", "{key}");
        }
        assert_eq!(recorded(&fx.pool, remote_id, JAR).await, 2);

        drop_verdicts(&fx.pool, &[digest]).await;
        drop(server);
        tdh::cleanup_member_repo(&fx.pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&fx.pool, virtual_id, dir.path()).await;
        fx.teardown().await;
    }

    /// The batched member policy read agrees with the per-member
    /// stricter-of-two helper for every mix of virtual/member configs.
    #[tokio::test]
    async fn batched_member_policies_match_the_per_member_helper() {
        let Some(fx) = tdh::Fixture::setup("virtual", "maven").await else {
            return;
        };
        let up = "http://upstream.example.test";
        let (closed, _, d1) = tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", up, 1).await;
        let (open, _, d2) = tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", up, 2).await;
        let (off, _, d3) = tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", up, 3).await;
        let (rec, _, d4) = tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", up, 4).await;
        tdh::enable_proxy_scan(&fx.pool, closed, "fail_closed").await;
        tdh::enable_proxy_scan(&fx.pool, open, "fail_open").await;
        tdh::enable_proxy_scan(&fx.pool, rec, "record_only").await;
        let members = proxy_helpers::authorized_virtual_members(&fx.pool, None, fx.repo_id)
            .await
            .unwrap_or_else(|_| panic!("authorized members"));
        assert_eq!(members.len(), 4);
        let check = |label: &'static str| {
            let members = members.clone();
            let pool = fx.pool.clone();
            let virtual_id = fx.repo_id;
            async move {
                let batched =
                    proxy_helpers::virtual_member_scan_policies(&pool, virtual_id, &members)
                        .await
                        .unwrap_or_else(|_| panic!("policies readable"));
                for (member, got) in members.iter().zip(batched) {
                    let single =
                        proxy_helpers::effective_virtual_scan_policy(&pool, virtual_id, member.id)
                            .await
                            .unwrap_or_else(|_| panic!("policy readable"));
                    assert_eq!(got, single, "{label}: {}", member.key);
                }
            }
        };
        check("virtual unscanned").await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
        check("virtual fail-closed").await;

        // An unreadable config fails the walk closed (503), never unscanned.
        let dead = tdh::try_pool().await.expect("pool");
        dead.close().await;
        let err = proxy_helpers::virtual_member_scan_policies(&dead, fx.repo_id, &members)
            .await
            .expect_err("closed pool");
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        // #4365 item 5: the per-member read and the direct Remote read agree.
        let err = proxy_helpers::effective_virtual_scan_policy(&dead, fx.repo_id, closed)
            .await
            .expect_err("closed pool");
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        let err = proxy_helpers::remote_scan_policy(&dead, closed)
            .await
            .expect_err("closed pool");
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);

        for (id, dir) in [(closed, d1), (open, d2), (off, d3), (rec, d4)] {
            tdh::cleanup_member_repo(&fx.pool, id, &dir).await;
        }
        fx.teardown().await;
    }

    /// Rows in `download_statistics` for a hosted artifact, polled (bounded)
    /// because `record_download` writes asynchronously (#2522).
    async fn hosted_downloads(pool: &PgPool, artifact_id: Uuid, expected: i64) -> i64 {
        let mut last = -1;
        for _ in 0..100 {
            last = sqlx::query_scalar(
                "SELECT COUNT(*) FROM download_statistics WHERE artifact_id = $1",
            )
            .bind(artifact_id)
            .fetch_one(pool)
            .await
            .expect("count download_statistics");
            if last >= expected {
                return last;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        last
    }

    /// A public hosted Maven repository holding `bytes` at `path`, attached
    /// to the fixture's virtual at `priority`. Returns `(id, dir, artifact)`.
    async fn attach_hosted_member(
        fx: &tdh::Fixture,
        state: &SharedState,
        path: &str,
        bytes: &[u8],
        priority: i32,
    ) -> (Uuid, std::path::PathBuf, Uuid) {
        let (hosted_id, hosted_key, hosted_dir) =
            tdh::create_repo(&fx.pool, "local", "maven").await;
        tdh::publish_repo(&fx.pool, hosted_id).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, priority).await;
        let info = tdh::make_repo_info(hosted_id, &hosted_key, &hosted_dir, "local", None);
        let artifact = tdh::seed_artifact(
            state,
            &fx.pool,
            &info,
            &format!("maven/{path}"),
            path,
            "widget",
            "1.0",
            "application/java-archive",
            Bytes::copy_from_slice(bytes),
            fx.user_id,
        )
        .await;
        (hosted_id, hosted_dir, artifact)
    }

    fn virtual_state(fx: &tdh::Fixture) -> SharedState {
        let storage = fx.storage_dir.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy)
    }

    /// The common real layout: hosted releases @1, a scanning Central proxy
    /// @2. The hosted copy is served (and counted once, #4268) and the
    /// scanning member's upstream is never contacted. For a GAV the hosted
    /// member owns, `local_owns` takes every Remote member out of the walk;
    /// for a path that names no GAV, the walk's own unscanned run serves it
    /// before the scanning member is reached.
    #[tokio::test]
    async fn virtual_hosted_member_before_a_scanning_remote_is_served() {
        let Some(fx) = tdh::Fixture::setup("virtual", "maven").await else {
            return;
        };
        let no_gav = "tools/widget/widget-1.0.jar";
        let state = virtual_state(&fx);
        let central = MockServer::start().await;
        mount(&central, JAR, jar("widget", "1.0"), 0).await;
        mount(&central, no_gav, jar("widget", "1.0"), 0).await;
        let hosted_bytes = b"hosted-jar".to_vec();
        let (hosted_id, hosted_dir, gav_row) =
            attach_hosted_member(&fx, &state, JAR, &hosted_bytes, 1).await;
        let info = tdh::make_repo_info(hosted_id, "unused", &hosted_dir, "local", None);
        let no_gav_row = tdh::seed_artifact(
            &state,
            &fx.pool,
            &info,
            &format!("maven/{no_gav}"),
            no_gav,
            "widget",
            "1.0",
            "application/java-archive",
            Bytes::copy_from_slice(&hosted_bytes),
            fx.user_id,
        )
        .await;
        let (remote_id, _, remote_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", &central.uri(), 2).await;
        tdh::enable_proxy_scan(&fx.pool, remote_id, "fail_closed").await;

        for (route, row) in [(JAR, gav_row), (no_gav, no_gav_row)] {
            let (status, body, headers) = pull(&state, &fx.repo_key, route).await;
            assert_eq!(status, StatusCode::OK, "{route}");
            assert_eq!(&body[..], &hosted_bytes[..], "{route}");
            assert!(headers.get("X-AK-Scan").is_none(), "{route}");
            assert_eq!(hosted_downloads(&fx.pool, row, 1).await, 1, "{route}");
        }

        central.verify().await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        fx.teardown().await;
    }

    /// #4987: the checksum walk takes the artifact walk's local-owns-G:A:V
    /// guard. A Remote member ahead of the hosted member that owns the G:A:V
    /// is never asked for the checksum, so it cannot hand out a digest for a
    /// coordinate published locally; the hosted member's checksum answers.
    /// A G:A:V no hosted member owns still resolves through the Remote.
    #[tokio::test]
    async fn virtual_checksum_of_a_locally_owned_gav_skips_remote_members() {
        let Some(fx) = tdh::Fixture::setup("virtual", "maven").await else {
            return;
        };
        let other = "com/acme/widget/2.0/widget-2.0.jar";
        let forged = b"0123456789abcdef0123456789abcdef01234567".to_vec();
        let state = virtual_state(&fx);
        let remote = MockServer::start().await;
        mount(&remote, &format!("{JAR}.sha1"), forged.clone(), 0).await;
        mount(&remote, &format!("{other}.sha1"), forged.clone(), 1).await;
        let (remote_id, _, remote_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", &remote.uri(), 1).await;
        let hosted_bytes = b"hosted-jar-4987".to_vec();
        let (hosted_id, hosted_dir, _row) =
            attach_hosted_member(&fx, &state, JAR, &hosted_bytes, 2).await;

        let (owned, owned_body, _) = pull(&state, &fx.repo_key, &format!("{JAR}.sha1")).await;
        let (unowned, unowned_body, _) = pull(&state, &fx.repo_key, &format!("{other}.sha1")).await;

        remote.verify().await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        fx.teardown().await;

        assert_eq!(owned, StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(&owned_body),
            compute_checksum(&hosted_bytes, ChecksumType::Sha1),
            "the hosted member's checksum, not the remote's"
        );
        assert_eq!(unowned, StatusCode::OK);
        assert_eq!(
            &unowned_body[..],
            &forged[..],
            "no local owner: the remote answers"
        );
    }

    /// A scanning member that misses (upstream 404) or refuses its body as
    /// not what upstream published (`.sha1` mismatch, 502) is a miss, not a
    /// verdict: the next, non-scanning member serves, unscanned.
    #[tokio::test]
    async fn virtual_scanning_member_miss_falls_through_to_the_next_member() {
        let Some(fx) = tdh::Fixture::setup("virtual", "maven").await else {
            return;
        };
        let state = virtual_state(&fx);
        let mismatched = "com/acme/widget/2.0/widget-2.0.jar";
        let scanning = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wpath(format!("/{JAR}")))
            .respond_with(ResponseTemplate::new(404))
            .expect(1..)
            .mount(&scanning)
            .await;
        let bad = jar("widget", "2.0");
        mount(&scanning, mismatched, bad.clone(), 1).await;
        Mock::given(method("GET"))
            .and(wpath(format!("/{mismatched}.sha1")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(b"0123456789abcdef0123456789abcdef01234567".to_vec()),
            )
            .mount(&scanning)
            .await;
        let plain = MockServer::start().await;
        let good = jar("widget", "1.0");
        let good2 = jar("widget", "2.0-plain");
        mount(&plain, JAR, good.clone(), 1).await;
        mount(&plain, mismatched, good2.clone(), 1).await;
        let (first, _, first_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", &scanning.uri(), 1).await;
        let (second, _, second_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", &plain.uri(), 2).await;
        tdh::enable_proxy_scan(&fx.pool, first, "fail_open").await;
        let digest = seed_verdict(&fx.pool, &bad, first, false).await;

        for (route, expected) in [(JAR, &good), (mismatched, &good2)] {
            let (status, body, headers) = pull(&state, &fx.repo_key, route).await;
            assert_eq!(status, StatusCode::OK, "{route}");
            assert_eq!(&body[..], &expected[..], "{route}: member 2's bytes");
            assert!(
                headers.get("X-AK-Scan").is_none(),
                "{route}: member 2 does not scan"
            );
            assert_eq!(recorded(&fx.pool, first, route).await, 0, "{route}");
        }

        scanning.verify().await;
        plain.verify().await;
        drop_verdicts(&fx.pool, &[digest]).await;
        tdh::cleanup_member_repo(&fx.pool, first, &first_dir).await;
        tdh::cleanup_member_repo(&fx.pool, second, &second_dir).await;
        fx.teardown().await;
    }

    /// A sidecar-mismatched body that cannot be evicted is retried once, then
    /// reported as still cached so the gate refuses with a retryable 503.
    #[tokio::test]
    async fn eviction_is_retried_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for (fail_first, expected_ok, expected_calls) in [(0, true, 1), (1, true, 2), (2, false, 2)]
        {
            let calls = AtomicUsize::new(0);
            let evicted = evict_with_one_retry(|| {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < fail_first {
                        Err(AppError::Storage("cache backend down".into()))
                    } else {
                        Ok(())
                    }
                }
            })
            .await;
            assert_eq!(evicted, expected_ok, "fail_first={fail_first}");
            assert_eq!(
                calls.load(Ordering::SeqCst),
                expected_calls,
                "fail_first={fail_first}"
            );
        }
    }

    /// A scanning member's quarantine hold (409) is final: the walk does not
    /// fall through to a lower-priority member for the same jar.
    #[tokio::test]
    async fn virtual_walk_stops_at_a_quarantined_scanning_member() {
        let Some(fx) = tdh::Fixture::setup("virtual", "maven").await else {
            return;
        };
        let bytes = jar("widget", "1.0");
        let held = MockServer::start().await;
        mount(&held, JAR, bytes.clone(), 1).await;
        let fallback = MockServer::start().await;
        mount(&fallback, JAR, bytes, 0).await;
        let (first, _, first_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", &held.uri(), 1).await;
        let (second, _, second_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "maven", &fallback.uri(), 2).await;
        for member in [first, second] {
            tdh::enable_proxy_scan(&fx.pool, member, "fail_open").await;
        }
        tdh::enable_proxy_quarantine(&fx.pool, first, 60).await;
        let storage = fx.storage_dir.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);

        let (status, _, _) = pull(&state, &fx.repo_key, JAR).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "the hold is final, not a miss"
        );

        fallback.verify().await;
        tdh::cleanup_member_repo(&fx.pool, first, &first_dir).await;
        tdh::cleanup_member_repo(&fx.pool, second, &second_dir).await;
        fx.teardown().await;
    }
}

/// #4963 (#4573 gaps): `X-Checksum-SHA1` on a Virtual's unscanned serve from a
/// Remote member, and on a HEAD for a remote Maven path.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod remote_sha1_header_4963_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use sha1::Digest;
    use wiremock::matchers::{method, path as wpath};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const JAR: &str = "com/acme/sha1gap/1.0/sha1gap-1.0.jar";
    const SNAPSHOT_JAR: &str = "com/acme/sha1gap/1.0-SNAPSHOT/sha1gap-1.0-SNAPSHOT.jar";

    fn sha1_of(bytes: &[u8]) -> String {
        hex::encode(sha1::Sha1::digest(bytes))
    }

    /// Serve `route` and, when `sidecar` is set, its `.sha1` (404 otherwise).
    async fn upstream(route: &str, body: &[u8], sidecar: Option<String>) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wpath(format!("/{route}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
            .mount(&server)
            .await;
        let sha1 = match sidecar {
            Some(hex) => ResponseTemplate::new(200).set_body_string(hex),
            None => ResponseTemplate::new(404),
        };
        Mock::given(method("GET"))
            .and(wpath(format!("/{route}.sha1")))
            .respond_with(sha1)
            .mount(&server)
            .await;
        server
    }

    fn proxied_state(pool: &PgPool, dir: &tempfile::TempDir) -> SharedState {
        let storage = dir.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), storage);
        tdh::build_state_with_proxy(pool.clone(), storage, proxy)
    }

    async fn pull(state: &SharedState, key: &str, route: &str) -> (StatusCode, Bytes, HeaderMap) {
        tdh::send_with_headers(
            tdh::router_anon(super::router(), state.clone()),
            tdh::get(format!("/{key}/{route}")),
        )
        .await
    }

    async fn head(state: &SharedState, key: &str, route: &str) -> (StatusCode, HeaderMap) {
        let (status, _, headers) = tdh::send_with_headers(
            tdh::router_anon(super::router(), state.clone()),
            tdh::head(format!("/{key}/{route}")),
        )
        .await;
        (status, headers)
    }

    fn sha1_header(headers: &HeaderMap) -> Option<&str> {
        headers
            .get("x-checksum-sha1")
            .map(|v| v.to_str().expect("ascii header"))
    }

    /// Commit `route` and its `.sha1` to `remote_key`'s proxy cache the way a
    /// client does: one pull of each.
    async fn warm(
        state: &SharedState,
        pull_key: &str,
        remote_key: &str,
        dir: &tempfile::TempDir,
        route: &str,
    ) {
        for path in [route.to_string(), format!("{route}.sha1")] {
            let (status, _, _) = pull(state, pull_key, &path).await;
            assert_eq!(status, StatusCode::OK, "warming {path}");
            tdh::await_proxy_sidecar(&dir.path().join(format!(
                "proxy-cache/{remote_key}/{path}/__cache_meta__.json"
            )))
            .await;
        }
    }

    /// A second Remote member of `virtual_id`, at `priority`.
    async fn add_remote_member(
        pool: &PgPool,
        virtual_id: Uuid,
        upstream_url: &str,
        priority: i32,
    ) -> (Uuid, String) {
        let (id, key, _dir) = tdh::create_repo(pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream_url)
            .bind(id)
            .execute(pool)
            .await
            .expect("point member at its upstream");
        tdh::link_virtual_member(pool, virtual_id, id, priority).await;
        tdh::publish_repo(pool, id).await;
        (id, key)
    }

    /// A warm Virtual GET and HEAD served by a Remote member carry the SHA-1
    /// of that member's cached `.sha1`, and fetch nothing to do it. Before,
    /// only a direct Remote serve did, so every jar through a Virtual cost
    /// Maven a second `.sha1` request.
    #[tokio::test]
    async fn virtual_remote_member_serve_carries_cached_sha1() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body: &[u8] = b"sha1gap-virtual-body";
        let server = upstream(JAR, body, Some(sha1_of(body))).await;
        let (remote_id, remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &server.uri()).await;
        let dir = tempfile::tempdir().unwrap();
        let state = proxied_state(&pool, &dir);

        // The client's first pull: usually no header (the client then fetches
        // `.sha1` itself). The pull also fetches the sidecar to verify the jar,
        // and the header is there when that lands in the cache first.
        let expected = sha1_of(body);
        let (status, _, cold) = pull(&state, &virtual_key, JAR).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            sha1_header(&cold).is_none_or(|sha1| sha1 == expected),
            "a cold serve states the right SHA-1 or none: {cold:?}"
        );
        warm(&state, &virtual_key, &remote_key, &dir, JAR).await;
        let before = server.received_requests().await.unwrap().len();

        let (status, served, headers) = pull(&state, &virtual_key, JAR).await;
        let (head_status, head_headers) = head(&state, &virtual_key, JAR).await;
        let after = server.received_requests().await.unwrap().len();

        assert_eq!(status, StatusCode::OK);
        assert_eq!(&served[..], body);
        assert_eq!(sha1_header(&headers), Some(expected.as_str()), "warm GET");
        assert_eq!(head_status, StatusCode::OK);
        assert_eq!(
            sha1_header(&head_headers),
            Some(expected.as_str()),
            "warm HEAD"
        );
        assert_eq!(
            after, before,
            "a warm serve reads the header from the cache"
        );

        tdh::cleanup_member_repo(&pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, dir.path()).await;
    }

    /// The header describes the member that served the bytes. Here the winner
    /// has no sidecar and a lower-priority member has one for different bytes:
    /// sending that one would fail the client's download of a correct body.
    #[tokio::test]
    async fn virtual_header_never_comes_from_a_member_that_did_not_serve() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (winner_body, loser_body): (&[u8], &[u8]) = (b"winner-bytes", b"loser-bytes");
        let winner_up = upstream(JAR, winner_body, None).await;
        let loser_up = upstream(JAR, loser_body, Some(sha1_of(loser_body))).await;
        let (winner_id, _winner_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &winner_up.uri()).await;
        let (loser_id, loser_key) = add_remote_member(&pool, virtual_id, &loser_up.uri(), 10).await;
        let dir = tempfile::tempdir().unwrap();
        let state = proxied_state(&pool, &dir);
        warm(&state, &loser_key, &loser_key, &dir, JAR).await;

        for _ in 0..2 {
            let (status, served, headers) = pull(&state, &virtual_key, JAR).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(&served[..], winner_body, "priority decides the bytes");
            assert_eq!(
                sha1_header(&headers),
                None,
                "the loser's SHA-1 must not leak"
            );
        }

        tdh::cleanup_member_repo(&pool, winner_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, loser_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, dir.path()).await;
    }

    /// A Virtual with a scanning member walks its unscanned members through a
    /// separate run; a Remote winner there carries the header too.
    #[tokio::test]
    async fn virtual_unscanned_run_beside_a_scanning_member_carries_cached_sha1() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body: &[u8] = b"sha1gap-walk-body";
        let unscanned_up = upstream(JAR, body, Some(sha1_of(body))).await;
        let scanning_up = upstream(JAR, b"never-served", None).await;
        let (remote_id, remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &unscanned_up.uri()).await;
        let (scanning_id, _scanning_key) =
            add_remote_member(&pool, virtual_id, &scanning_up.uri(), 10).await;
        tdh::enable_proxy_scan(&pool, scanning_id, "fail_open").await;
        let dir = tempfile::tempdir().unwrap();
        let state = proxied_state(&pool, &dir);
        warm(&state, &remote_key, &remote_key, &dir, JAR).await;

        let (status, served, headers) = pull(&state, &virtual_key, JAR).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(&served[..], body);
        assert!(
            headers.get("X-AK-Scan").is_none(),
            "the unscanned member won"
        );
        assert_eq!(sha1_header(&headers), Some(sha1_of(body).as_str()));

        tdh::cleanup_member_repo(&pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, scanning_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, dir.path()).await;
    }

    /// Negative control: a hosted member owning the coordinate disables every
    /// Remote member, scanning or not, and its row's stored checksums still
    /// reach the client. Passes without the #4963 change too.
    #[tokio::test]
    async fn virtual_hosted_winner_beside_a_scanning_member_keeps_stored_checksums() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body: &[u8] = b"sha1gap-hosted-body";
        let (hosted_id, _hosted_key, hosted_dir) = tdh::create_repo(&pool, "local", "maven").await;
        tdh::publish_repo(&pool, hosted_id).await;
        let sha1 = sha1_of(body);
        let md5 = compute_checksum(body, ChecksumType::Md5);
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, checksum_sha1, checksum_md5, content_type, storage_key) \
             VALUES ($1, $2, 'sha1gap', '1.0', $3, $4, $5, $6, 'application/java-archive', $7)",
        )
        .bind(hosted_id)
        .bind(JAR)
        .bind(body.len() as i64)
        .bind(crate::services::artifact_service::ArtifactService::calculate_sha256(body))
        .bind(&sha1)
        .bind(&md5)
        .bind(format!("maven/{JAR}"))
        .execute(&pool)
        .await
        .expect("seed hosted row");

        let (virtual_id, virtual_key, _vdir) = tdh::create_repo(&pool, "virtual", "maven").await;
        tdh::link_virtual_member(&pool, virtual_id, hosted_id, 1).await;
        let scanning_up = upstream(JAR, b"never-served", None).await;
        let (scanning_id, _scanning_key) =
            add_remote_member(&pool, virtual_id, &scanning_up.uri(), 10).await;
        tdh::enable_proxy_scan(&pool, scanning_id, "fail_open").await;
        let state = proxied_state(&pool, &tempfile::tempdir().unwrap());
        state
            .storage_for_repo(&crate::storage::StorageLocation {
                backend: "filesystem".to_string(),
                path: hosted_dir.to_string_lossy().into_owned(),
            })
            .expect("storage_for_repo")
            .put(&format!("maven/{JAR}"), Bytes::copy_from_slice(body))
            .await
            .expect("put hosted bytes");

        let (status, served, headers) = pull(&state, &virtual_key, JAR).await;

        tdh::cleanup_member_repo(&pool, scanning_id, hosted_dir.as_path()).await;
        tdh::cleanup_member_repo(&pool, hosted_id, hosted_dir.as_path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, hosted_dir.as_path()).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(&served[..], body);
        assert_eq!(sha1_header(&headers), Some(sha1.as_str()));
        assert_eq!(
            headers.get("x-checksum-md5").map(|v| v.to_str().unwrap()),
            Some(md5.as_str())
        );
    }

    /// A `-SNAPSHOT` is mutable, so its cached sidecar may describe an older
    /// deploy: no header through a Virtual, as on the direct Remote route.
    #[tokio::test]
    async fn virtual_snapshot_serve_carries_no_sha1() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body: &[u8] = b"sha1gap-snapshot-body";
        let server = upstream(SNAPSHOT_JAR, body, Some(sha1_of(body))).await;
        let (remote_id, remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &server.uri()).await;
        let dir = tempfile::tempdir().unwrap();
        let state = proxied_state(&pool, &dir);
        warm(&state, &virtual_key, &remote_key, &dir, SNAPSHOT_JAR).await;

        let (status, _, headers) = pull(&state, &virtual_key, SNAPSHOT_JAR).await;
        let (head_status, head_headers) = head(&state, &virtual_key, SNAPSHOT_JAR).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(sha1_header(&headers), None);
        assert_eq!(head_status, StatusCode::OK);
        assert_eq!(sha1_header(&head_headers), None);

        tdh::cleanup_member_repo(&pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, dir.path()).await;
    }

    /// A HEAD has no body to fill the cache with, so on a cold path the cached
    /// sidecar a GET relies on never appears. It resolves the sidecar instead,
    /// on a direct Remote and through a Virtual. Before, a cold HEAD carried no
    /// header however often it was repeated.
    #[tokio::test]
    async fn cold_head_resolves_the_sidecar_on_remote_and_virtual() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body: &[u8] = b"sha1gap-cold-head-body";
        let expected = sha1_of(body);

        let server = upstream(JAR, body, Some(expected.clone())).await;
        let (remote_id, remote_key, virtual_id, _) =
            tdh::create_remote_and_virtual(&pool, "maven", &server.uri()).await;
        let dir = tempfile::tempdir().unwrap();
        let state = proxied_state(&pool, &dir);
        let (status, headers) = head(&state, &remote_key, JAR).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sha1_header(&headers), Some(expected.as_str()), "Remote");
        tdh::cleanup_member_repo(&pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, dir.path()).await;

        let (remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &server.uri()).await;
        let dir = tempfile::tempdir().unwrap();
        let state = proxied_state(&pool, &dir);
        let (status, headers) = head(&state, &virtual_key, JAR).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sha1_header(&headers), Some(expected.as_str()), "Virtual");
        tdh::cleanup_member_repo(&pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, dir.path()).await;
    }

    /// A warm HEAD on a direct Remote answers from the cache; with no sidecar
    /// upstream, a HEAD answers 200 without the header.
    #[tokio::test]
    async fn remote_head_warm_uses_cache_and_missing_sidecar_omits_header() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body: &[u8] = b"sha1gap-warm-head-body";
        let server = upstream(JAR, body, Some(sha1_of(body))).await;
        let (remote_id, remote_key, virtual_id, _) =
            tdh::create_remote_and_virtual(&pool, "maven", &server.uri()).await;
        let dir = tempfile::tempdir().unwrap();
        let state = proxied_state(&pool, &dir);
        warm(&state, &remote_key, &remote_key, &dir, JAR).await;
        let before = server.received_requests().await.unwrap().len();
        let (status, headers) = head(&state, &remote_key, JAR).await;
        let after = server.received_requests().await.unwrap().len();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sha1_header(&headers), Some(sha1_of(body).as_str()));
        assert_eq!(after, before, "a warm HEAD contacts no upstream");
        tdh::cleanup_member_repo(&pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, dir.path()).await;

        let bare = upstream(JAR, body, None).await;
        let (remote_id, remote_key, virtual_id, _) =
            tdh::create_remote_and_virtual(&pool, "maven", &bare.uri()).await;
        let dir = tempfile::tempdir().unwrap();
        let state = proxied_state(&pool, &dir);
        let (status, headers) = head(&state, &remote_key, JAR).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sha1_header(&headers), None);
        tdh::cleanup_member_repo(&pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, dir.path()).await;
    }

    async fn jar_reads(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.path() == format!("/{JAR}"))
            .count()
    }

    /// Pull `JAR` once through each route that can fill the Remote's cache.
    async fn pull_on_every_route(state: &SharedState, remote: &str, virt: &str, body: &[u8]) {
        use crate::api::handlers::{general, repositories};
        for (name, router, uri) in [
            ("maven virtual", super::router(), format!("/{virt}/{JAR}")),
            (
                "general virtual",
                general::router(),
                format!("/{virt}/{JAR}"),
            ),
            (
                "artifacts virtual",
                repositories::router(),
                format!("/{virt}/artifacts/{JAR}"),
            ),
            (
                "general remote",
                general::router(),
                format!("/{remote}/{JAR}"),
            ),
        ] {
            let (status, served) =
                tdh::send(tdh::router_anon(router, state.clone()), tdh::get(uri)).await;
            assert_eq!(status, StatusCode::OK, "{name}: {served:?}");
            assert_eq!(&served[..], body, "{name}");
            // Let the background cache writer settle, so a wrongful commit is
            // there for the next route to find.
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }

    /// A jar that disagrees with its member's `.sha1` is streamed but never
    /// committed, whichever route filled the member's cache. One committed copy
    /// would be served to every later client.
    #[tokio::test]
    async fn a_jar_that_fails_its_sha1_is_not_cached_through_any_route() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body: &[u8] = b"bytes-that-do-not-match";
        let server = upstream(JAR, body, Some(sha1_of(b"the published bytes"))).await;
        let (remote_id, remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &server.uri()).await;
        tdh::publish_repo(&pool, virtual_id).await;
        let dir = tempfile::tempdir().unwrap();
        let state = proxied_state(&pool, &dir);
        pull_on_every_route(&state, &remote_key, &virtual_key, body).await;
        let reads = jar_reads(&server).await;
        tdh::cleanup_member_repo(&pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, dir.path()).await;
        assert_eq!(reads, 4, "every pull went to the upstream");
    }

    /// Control: a matching jar is committed on the first pull and served from the
    /// cache on every other route.
    #[tokio::test]
    async fn a_jar_that_matches_its_sha1_is_cached_through_a_virtual() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body: &[u8] = b"the published bytes";
        let server = upstream(JAR, body, Some(sha1_of(body))).await;
        let (remote_id, remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&pool, "maven", &server.uri()).await;
        tdh::publish_repo(&pool, virtual_id).await;
        let dir = tempfile::tempdir().unwrap();
        let state = proxied_state(&pool, &dir);
        let (status, _, _) = pull(&state, &virtual_key, JAR).await;
        assert_eq!(status, StatusCode::OK);
        tdh::await_proxy_sidecar(&dir.path().join(format!(
            "proxy-cache/{remote_key}/{JAR}/__cache_meta__.json"
        )))
        .await;
        pull_on_every_route(&state, &remote_key, &virtual_key, body).await;
        let reads = jar_reads(&server).await;
        tdh::cleanup_member_repo(&pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&pool, virtual_id, dir.path()).await;
        assert_eq!(reads, 1, "one upstream download");
    }
}

/// #4365 item 1: Maven/sbt `(cache_key, scannable)` decisions, per layout. For
/// every well-formed path the key is exactly the path the cache already used,
/// so no warm entry is orphaned.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn jvm_serve_key_table() {
        for (path, key, scannable) in [
            (
                "com/acme/widget/1.0/widget-1.0.jar",
                "com/acme/widget/1.0/widget-1.0.jar",
                true,
            ),
            (
                "com/acme/widget/1.0/widget-1.0.war",
                "com/acme/widget/1.0/widget-1.0.war",
                true,
            ),
            (
                "com/acme/widget/1.0/widget-1.0.aar",
                "com/acme/widget/1.0/widget-1.0.aar",
                true,
            ),
            (
                "com/acme/widget/1.0/widget-1.0.JAR/",
                "com/acme/widget/1.0/widget-1.0.JAR",
                true,
            ),
            (
                "/com/acme/widget/1.0/widget-1.0.jar",
                "com/acme/widget/1.0/widget-1.0.jar",
                true,
            ),
            (
                "com/acme/widget/1.0/widget-1.0.pom",
                "com/acme/widget/1.0/widget-1.0.pom",
                false,
            ),
            (
                "com/acme/widget/1.0/widget-1.0.pom/",
                "com/acme/widget/1.0/widget-1.0.pom",
                false,
            ),
            (
                "com/acme/widget/1.0/widget-1.0.module",
                "com/acme/widget/1.0/widget-1.0.module",
                false,
            ),
            (
                "com/acme/widget/1.0/widget-1.0.jar.sha1",
                "com/acme/widget/1.0/widget-1.0.jar.sha1",
                false,
            ),
            (
                "com/acme/widget/1.0/widget-1.0-sources.jar",
                "com/acme/widget/1.0/widget-1.0-sources.jar",
                false,
            ),
            (
                "com/acme/widget/maven-metadata.xml",
                "com/acme/widget/maven-metadata.xml",
                false,
            ),
            // sbt / Ivy layout.
            (
                "org.acme/widget_2.13/1.0/jars/widget_2.13.jar",
                "org.acme/widget_2.13/1.0/jars/widget_2.13.jar",
                true,
            ),
            (
                "org.acme/widget_2.13/1.0/ivys/ivy.xml",
                "org.acme/widget_2.13/1.0/ivys/ivy.xml",
                false,
            ),
            // An ambiguous spelling never classifies as a companion file.
            (
                "com/acme/widget/1.0/widget-1.0.jar;.pom",
                "com/acme/widget/1.0/widget-1.0.jar;.pom",
                true,
            ),
        ] {
            let got = jvm_proxy_serve_key(path);
            assert_eq!(
                (got.cache_key.as_str(), got.scannable),
                (key, scannable),
                "{path}"
            );
            // The scan target agrees with the key on every path.
            assert_eq!(maven_scan_target(path).is_some(), scannable, "{path}");
            if let Some(target) = maven_scan_target(path) {
                assert_eq!(target.path, key, "{path}");
            }
        }
    }

    /// #4365 item 6: the curated package AND version come from the
    /// cache-normalized path, so a trailing or doubled `/` names the same
    /// curation target as the canonical spelling.
    #[test]
    fn curation_target_uses_the_cache_normalized_path() {
        let expected = Some(("com.acme:widget".to_string(), Some("1.0".to_string())));
        for path in [
            "com/acme/widget/1.0/widget-1.0.jar",
            "com/acme/widget/1.0/widget-1.0.jar/",
            "/com/acme/widget/1.0/widget-1.0.jar//",
        ] {
            assert_eq!(maven_curation_target(path), expected, "{path}");
        }
        assert_eq!(
            maven_curation_target("com/acme/widget/1.0/widget-1.0.jar.sha1/"),
            None
        );
        assert_eq!(
            maven_curation_target("com/acme/widget/maven-metadata.xml"),
            None
        );
    }
}

/// #4365 item 5 at the route: an unreadable scan-on-proxy config is a 503 on
/// the direct Remote route and on the Virtual walk, before any upstream
/// request (it used to stream the Remote pull unscanned).
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod unreadable_config_route_4365_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    const JAR: &str = "com/acme/widget/1.0/widget-1.0.jar";

    async fn upstream() -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(b"jar".to_vec()))
            .mount(&server)
            .await;
        server
    }

    async fn hits(server: &wiremock::MockServer) -> usize {
        server.received_requests().await.expect("recording").len()
    }

    #[tokio::test]
    async fn unreadable_config_is_503_on_remote_and_virtual_routes() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        let Some((faulty, schema)) = tdh::pool_with_unreadable_scan_configs().await else {
            fx.teardown().await;
            return;
        };
        let server = upstream().await;
        sqlx::query("UPDATE repositories SET upstream_url = $2, is_public = true WHERE id = $1")
            .bind(fx.repo_id)
            .bind(server.uri())
            .execute(&fx.pool)
            .await
            .expect("point at upstream");
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let dir = fx.storage_dir.to_str().unwrap().to_string();
        let state = tdh::build_state_with_proxy(
            faulty.clone(),
            &dir,
            tdh::build_proxy_service_with_fs(faulty.clone(), &dir),
        );
        let (remote_status, _) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            tdh::get(format!("/{}/{JAR}", fx.repo_key)),
        )
        .await;
        let remote_hits = hits(&server).await;

        // A Virtual over the same (scanning) Remote member.
        let Some(vfx) = tdh::Fixture::setup("virtual", "maven").await else {
            tdh::drop_unreadable_scan_configs(&fx.pool, &schema).await;
            fx.teardown().await;
            return;
        };
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(vfx.repo_id)
            .execute(&vfx.pool)
            .await
            .expect("public virtual");
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(vfx.repo_id)
        .bind(fx.repo_id)
        .execute(&vfx.pool)
        .await
        .expect("attach member");
        let (virtual_status, _) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!("/{}/{JAR}", vfx.repo_key)),
        )
        .await;
        let virtual_hits = hits(&server).await;

        tdh::drop_unreadable_scan_configs(&fx.pool, &schema).await;
        faulty.close().await;
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(vfx.repo_id)
            .execute(&vfx.pool)
            .await;
        vfx.teardown().await;
        fx.teardown().await;

        assert_eq!(
            remote_status,
            StatusCode::SERVICE_UNAVAILABLE,
            "direct Remote"
        );
        assert_eq!(
            virtual_status,
            StatusCode::SERVICE_UNAVAILABLE,
            "Virtual walk"
        );
        assert_eq!(remote_hits, 0, "refused before any upstream request");
        assert_eq!(virtual_hits, 0, "refused before any upstream request");
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod age_gate_4702_tests {
    //! #4702: the publish-age gate on Maven Remote and Virtual repositories.
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::extract::{Path, State};
    use wiremock::matchers::{method, path as wm_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const G: &str = "com/example/agegate";
    const OLD: &str = "1.0.0";
    const YOUNG: &str = "2.0.0";

    fn http_date(t: chrono::DateTime<chrono::Utc>) -> String {
        t.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
    }

    fn file(version: &str, ext: &str) -> String {
        format!("{G}/widget/{version}/widget-{version}.{ext}")
    }

    /// An upstream with one old (2024) and one young (a day old) version:
    /// POMs carrying `Last-Modified`, jars, jar `.sha1`s and a GA-level
    /// `maven-metadata.xml` listing both, whose `lastUpdated` is the young
    /// deploy (or `last_updated` when given).
    async fn upstream(last_updated: Option<&str>) -> MockServer {
        let mock = MockServer::start().await;
        let young_at = chrono::Utc::now() - chrono::Duration::days(1);
        for (version, at) in [
            (
                OLD,
                chrono::DateTime::parse_from_rfc3339("2024-01-02T03:04:05Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            ),
            (YOUNG, young_at),
        ] {
            Mock::given(method("GET"))
                .and(wm_path(format!("/{}", file(version, "pom"))))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "text/xml")
                        .insert_header("last-modified", http_date(at).as_str())
                        .set_body_string(format!(
                            "<project><version>{version}</version></project>"
                        )),
                )
                .mount(&mock)
                .await;
            let jar = format!("jar-{version}");
            Mock::given(method("GET"))
                .and(wm_path(format!("/{}", file(version, "jar"))))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/java-archive")
                        .insert_header("last-modified", http_date(at).as_str())
                        .set_body_bytes(jar.clone().into_bytes()),
                )
                .mount(&mock)
                .await;
            Mock::given(method("GET"))
                .and(wm_path(format!("/{}.sha1", file(version, "jar"))))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_string(hex::encode(sha1::Sha1::digest(jar.as_bytes()))),
                )
                .mount(&mock)
                .await;
        }
        let lu = last_updated
            .map(str::to_string)
            .unwrap_or_else(|| young_at.format("%Y%m%d%H%M%S").to_string());
        Mock::given(method("GET"))
            .and(wm_path(format!("/{G}/widget/maven-metadata.xml")))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata>\n  \
                 <groupId>com.example.agegate</groupId>\n  <artifactId>widget</artifactId>\n  \
                 <versioning>\n    <latest>{YOUNG}</latest>\n    <release>{YOUNG}</release>\n    \
                 <versions>\n      <version>{OLD}</version>\n      <version>{YOUNG}</version>\n    \
                 </versions>\n    <lastUpdated>{lu}</lastUpdated>\n  </versioning>\n</metadata>\n"
            )))
            .mount(&mock)
            .await;
        mock
    }

    async fn gated_remote(
        pool: &PgPool,
        mock: &MockServer,
        mode: &str,
    ) -> (Uuid, String, std::path::PathBuf) {
        let (id, key, dir) = tdh::create_repo(pool, "remote", "maven").await;
        sqlx::query(
            "UPDATE repositories SET upstream_url = $1, age_gate_enabled = true, \
             age_gate_min_age_days = 7, age_gate_mode = $2 WHERE id = $3",
        )
        .bind(mock.uri())
        .bind(mode)
        .bind(id)
        .execute(pool)
        .await
        .expect("gate the remote");
        tdh::publish_repo(pool, id).await;
        (id, key, dir)
    }

    async fn get(state: &SharedState, key: &str, path: &str) -> (StatusCode, Bytes) {
        let resp = get_response(state, key, path).await;
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("body");
        (status, body)
    }

    async fn get_response(state: &SharedState, key: &str, path: &str) -> Response {
        match download(
            State(state.clone()),
            Extension(None),
            Path((key.to_string(), path.to_string())),
            axum::http::HeaderMap::new(),
            crate::api::middleware::download_telemetry::DownloadContext::default(),
        )
        .await
        {
            Ok(r) => r,
            Err(r) => r,
        }
    }

    /// #5151: a threshold of 0 needs no publish time, so an unreadable POM is
    /// no reason to refuse the download.
    #[tokio::test]
    async fn zero_days_does_not_need_a_readable_pom_5151() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{}", file(OLD, "pom"))))
            .respond_with(ResponseTemplate::new(500))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{}", file(OLD, "jar"))))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(&b"zero-jar"[..]))
            .mount(&mock)
            .await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        sqlx::query("UPDATE repositories SET age_gate_min_age_days = 0 WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("lower the threshold");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);

        let (status, body) = get(&state, &key, &file(OLD, "jar")).await;
        tdh::cleanup_member_repo(&pool, id, &dir).await;

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(&body[..], b"zero-jar");
    }

    async fn requested(mock: &MockServer, path: &str) -> bool {
        mock.received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .any(|r| r.url.path() == format!("/{path}"))
    }

    async fn drop_repo(pool: &PgPool, id: Uuid) {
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

    /// #6786: a listing that leaves versions undated without reading their
    /// POMs (here a checksum sidecar, which has no POM probe budget; past
    /// `LISTING_MAX_POM_PROBES` on a metadata request alike) withholds them
    /// but records no pending review for them. A download still dates the
    /// version from its own POM: the young one is refused with the 451 and
    /// its review carries the date, the old one is served without a review.
    #[tokio::test]
    async fn undated_listing_records_no_review_but_download_still_gates_6786() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mock = upstream(None).await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let reviews = |version: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_as::<_, (String, bool)>(
                    "SELECT status, upstream_published_at IS NOT NULL FROM age_gate_reviews \
                     WHERE repository_id = $1 AND package_version = $2",
                )
                .bind(id)
                .bind(version)
                .fetch_all(&pool)
                .await
                .unwrap_or_default()
            }
        };

        let listing = get(&state, &key, &format!("{G}/widget/maven-metadata.xml.sha1")).await;
        let after_listing = (reviews(OLD).await, reviews(YOUNG).await);
        let young = get(&state, &key, &file(YOUNG, "jar")).await;
        let old = get(&state, &key, &file(OLD, "jar")).await;
        let after_downloads = (reviews(OLD).await, reviews(YOUNG).await);
        let young_jar_fetched = requested(&mock, &file(YOUNG, "jar")).await;
        let _ = sqlx::query("DELETE FROM age_gate_reviews WHERE repository_id = $1")
            .bind(id)
            .execute(&pool)
            .await;
        tdh::cleanup_member_repo(&pool, id, &dir).await;

        assert_eq!(listing.0, StatusCode::OK);
        assert_eq!(
            after_listing,
            (vec![], vec![]),
            "a listing that only failed to date versions records no review for them"
        );
        assert_eq!(
            young.0,
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            "a young version the listing left undated is still refused on download: {}",
            String::from_utf8_lossy(&young.1)
        );
        assert!(!young_jar_fetched, "the refused jar is not fetched");
        assert_eq!(old.0, StatusCode::OK, "{}", String::from_utf8_lossy(&old.1));
        assert_eq!(
            after_downloads,
            (vec![], vec![("pending".to_string(), true)]),
            "the download records a dated review for the young version only"
        );
    }

    /// #6786: a version whose POM a listing read but which carries no
    /// `Last-Modified` is withheld and still reviewed (an admin can act on
    /// it); the same version on a checksum request, which reads no POM, is
    /// withheld without a review.
    #[tokio::test]
    async fn listing_reviews_a_read_pom_without_a_date_but_not_an_unread_one_6786() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{G}/nodate/1.0.0/nodate-1.0.0.pom")))
            .respond_with(ResponseTemplate::new(200).set_body_string("<project/>"))
            .mount(&mock)
            .await;
        let recent = (chrono::Utc::now() - chrono::Duration::days(1))
            .format("%Y%m%d%H%M%S")
            .to_string();
        Mock::given(method("GET"))
            .and(wm_path(format!("/{G}/nodate/maven-metadata.xml")))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata>\
                 <groupId>com.example.agegate</groupId><artifactId>nodate</artifactId>\
                 <versioning><latest>1.0.0</latest><release>1.0.0</release>\
                 <versions><version>1.0.0</version></versions>\
                 <lastUpdated>{recent}</lastUpdated></versioning></metadata>\n"
            )))
            .mount(&mock)
            .await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let reviews = || {
            let pool = pool.clone();
            async move {
                sqlx::query_as::<_, (String, bool)>(
                    "SELECT status, upstream_published_at IS NOT NULL FROM age_gate_reviews \
                     WHERE repository_id = $1 AND package_version = '1.0.0'",
                )
                .bind(id)
                .fetch_all(&pool)
                .await
                .unwrap_or_default()
            }
        };
        let path = format!("{G}/nodate/maven-metadata.xml");

        let sidecar = get(&state, &key, &format!("{path}.sha1")).await;
        let pom_read_by_sidecar =
            requested(&mock, &format!("{G}/nodate/1.0.0/nodate-1.0.0.pom")).await;
        let after_sidecar = reviews().await;
        let listing = get(&state, &key, &path).await;
        let pom_read_by_listing =
            requested(&mock, &format!("{G}/nodate/1.0.0/nodate-1.0.0.pom")).await;
        let after_listing = reviews().await;
        let _ = sqlx::query("DELETE FROM age_gate_reviews WHERE repository_id = $1")
            .bind(id)
            .execute(&pool)
            .await;
        tdh::cleanup_member_repo(&pool, id, &dir).await;

        assert_eq!(sidecar.0, StatusCode::OK);
        assert!(!pom_read_by_sidecar, "a checksum request reads no POM");
        assert_eq!(
            after_sidecar,
            vec![],
            "a version the pass did not try to date is not reviewed"
        );
        assert_eq!(listing.0, StatusCode::OK);
        assert!(pom_read_by_listing, "the metadata request reads the POM");
        assert!(
            !String::from_utf8_lossy(&listing.1).contains("<version>1.0.0</version>"),
            "an undated version is withheld: {}",
            String::from_utf8_lossy(&listing.1)
        );
        assert_eq!(
            after_listing,
            vec![("pending".to_string(), false)],
            "a POM read without a date is still reviewed"
        );
    }

    /// A version younger than the gate is refused with the shared 451 on
    /// its jar, its POM and its `.sha1`, without fetching the jar; the old
    /// version downloads; the GA metadata lists only the old version, and
    /// its `.sha1` describes the filtered body.
    #[tokio::test]
    async fn remote_gate_refuses_young_files_and_filters_metadata_4702() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mock = upstream(None).await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);

        let jar = get(&state, &key, &file(YOUNG, "jar")).await;
        let pom = get(&state, &key, &file(YOUNG, "pom")).await;
        let sha1 = get(&state, &key, &format!("{}.sha1", file(YOUNG, "jar"))).await;
        let old = get(&state, &key, &file(OLD, "jar")).await;
        let meta = get(&state, &key, &format!("{G}/widget/maven-metadata.xml")).await;
        let meta_sha1 = get(&state, &key, &format!("{G}/widget/maven-metadata.xml.sha1")).await;
        let missing = get(&state, &key, &file("9.9.9", "jar")).await;
        let missing_reviews: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM age_gate_reviews WHERE repository_id = $1 \
             AND package_version = '9.9.9'",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap_or(-1);
        let young_jar_fetched = requested(&mock, &file(YOUNG, "jar")).await;
        let young_sha1_fetched = requested(&mock, &format!("{}.sha1", file(YOUNG, "jar"))).await;
        let reviews: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM age_gate_reviews WHERE repository_id = $1 \
             AND package_name = 'com.example.agegate:widget' AND package_version = $2",
        )
        .bind(id)
        .bind(YOUNG)
        .fetch_one(&pool)
        .await
        .unwrap_or(0);
        let _ = sqlx::query("DELETE FROM age_gate_reviews WHERE repository_id = $1")
            .bind(id)
            .execute(&pool)
            .await;
        drop_repo(&pool, id).await;

        for (what, (status, body)) in [("jar", &jar), ("pom", &pom), ("jar.sha1", &sha1)] {
            assert_eq!(
                *status,
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
                "young {what}: {}",
                String::from_utf8_lossy(body)
            );
            let json: serde_json::Value = serde_json::from_slice(body).expect("451 body is JSON");
            assert_eq!(json["error"], "age_gate_blocked", "{what}");
            assert_eq!(json["package"], "com.example.agegate:widget", "{what}");
            assert_eq!(json["version"], YOUNG, "{what}");
            assert_eq!(json["min_age_days"], 7, "{what}");
        }
        assert!(
            !young_jar_fetched,
            "a refused jar must not be fetched upstream"
        );
        assert!(
            !young_sha1_fetched,
            "a refused checksum must not be fetched upstream"
        );
        assert_eq!(reviews, 1, "the refusal records one pending review");
        assert_eq!(
            missing.0,
            StatusCode::NOT_FOUND,
            "a version the upstream does not have is a plain miss: {}",
            String::from_utf8_lossy(&missing.1)
        );
        assert_eq!(missing_reviews, 0, "a miss records no review");

        assert_eq!(old.0, StatusCode::OK);
        assert_eq!(&old.1[..], format!("jar-{OLD}").as_bytes());

        assert_eq!(meta.0, StatusCode::OK);
        let xml = String::from_utf8_lossy(&meta.1).to_string();
        let (_, _, versions) = crate::formats::maven::parse_metadata_versions(&xml).unwrap();
        assert_eq!(versions, vec![OLD.to_string()], "{xml}");
        assert!(xml.contains(&format!("<latest>{OLD}</latest>")), "{xml}");
        assert!(xml.contains(&format!("<release>{OLD}</release>")), "{xml}");
        assert_eq!(meta_sha1.0, StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(&meta_sha1.1),
            hex::encode(sha1::Sha1::digest(&meta.1)),
            "the metadata checksum describes the filtered body"
        );
    }

    /// #6382: a gated document the strict parser rejects is refused with the
    /// gate's retryable 503, on the listing and on its checksum sidecar, so a
    /// lenient resolver cannot read it as an unfiltered version list.
    #[tokio::test]
    async fn unparseable_gated_metadata_is_refused_6382() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata><versioning>\
                     <versions><version>2.0.0</version></versions></versioning></metadata>\n"
            .to_vec();
        let mock = upstream_with_metadata(body).await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let path = format!("{G}/widget/maven-metadata.xml");
        let meta = get(&state, &key, &path).await;
        let sha1 = get(&state, &key, &format!("{path}.sha1")).await;
        drop_repo(&pool, id).await;

        for (what, (status, body)) in [("metadata", &meta), ("sha1", &sha1)] {
            assert_eq!(
                *status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{what}: {}",
                String::from_utf8_lossy(body)
            );
            let json: serde_json::Value = serde_json::from_slice(body).expect("503 body is JSON");
            assert_eq!(json["error"], "age_gate_unavailable", "{what}");
            assert_eq!(json["package"], "com.example.agegate:widget", "{what}");
        }
    }

    /// #6411: group-level plugin-prefix metadata has no version index or GAV
    /// ids, so it is not an unparseable listing. A gated Remote and a gated
    /// Virtual member must keep serving it, or `mvn prefix:goal` breaks.
    #[tokio::test]
    async fn plugin_prefix_metadata_is_served_by_gated_remote_and_virtual_6411() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        const PLUGIN_PATH: &str = "org/apache/maven/plugins/maven-metadata.xml";
        let body = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata>\n  <plugins>\n    \
                     <plugin>\n      <name>Maven Compiler Plugin</name>\n      \
                     <prefix>compiler</prefix>\n      \
                     <artifactId>maven-compiler-plugin</artifactId>\n    </plugin>\n  \
                     </plugins>\n</metadata>\n"
            .to_vec();
        let mock = upstream_with_metadata_at(PLUGIN_PATH, body.clone()).await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);

        let remote = get(&state, &key, PLUGIN_PATH).await;
        let (virtual_id, virtual_key, _) = tdh::create_repo(&pool, "virtual", "maven").await;
        tdh::link_virtual_member(&pool, virtual_id, id, 0).await;
        tdh::publish_repo(&pool, virtual_id).await;
        let virtual_meta = get(&state, &virtual_key, PLUGIN_PATH).await;
        drop_repo(&pool, virtual_id).await;
        drop_repo(&pool, id).await;

        assert_eq!(
            remote.0,
            StatusCode::OK,
            "Remote: {}",
            String::from_utf8_lossy(&remote.1)
        );
        assert_eq!(remote.1, Bytes::from(body));
        assert_eq!(
            virtual_meta.0,
            StatusCode::OK,
            "Virtual: {}",
            String::from_utf8_lossy(&virtual_meta.1)
        );
        let xml = String::from_utf8_lossy(&virtual_meta.1);
        assert!(xml.contains("<prefix>compiler</prefix>"), "{xml}");
        assert!(
            xml.contains("<artifactId>maven-compiler-plugin</artifactId>"),
            "{xml}"
        );
    }

    /// #6382: non-UTF-8 bytes cannot be checked for withheld versions, so a
    /// gated listing refuses them instead of serving them verbatim.
    #[tokio::test]
    async fn non_utf8_gated_metadata_is_refused_6382() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body = b"\xff\xfe<metadata><groupId>com.example.agegate</groupId>\
                     <artifactId>widget</artifactId><versioning><versions>\
                     <version>2.0.0</version></versions></versioning></metadata>"
            .to_vec();
        let mock = upstream_with_metadata(body).await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let (status, body) = get(&state, &key, &format!("{G}/widget/maven-metadata.xml")).await;
        drop_repo(&pool, id).await;

        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("503 body is JSON");
        assert_eq!(json["error"], "age_gate_unavailable");
    }

    /// #6382: if the rewriter cannot reproduce a document that was parsed for
    /// dating, refuse it rather than falling back to the upstream bytes. A
    /// blocked version the document does not list forces `None` from the
    /// rewriter, which is the divergence the guard is for.
    #[test]
    fn failed_listing_rewrite_refuses_upstream_bytes_6382() {
        let xml = "<?xml version=\"1.0\"?><metadata><groupId>com.example.agegate</groupId>\
                   <artifactId>widget</artifactId><versioning><versions>\
                   <version>1.0.0</version></versions></versioning></metadata>";
        let blocked = std::collections::HashSet::from(["2.0.0".to_string()]);
        let err = rewrite_gated_listing(xml, &blocked, "remote", "com.example.agegate:widget")
            .expect_err("a failed rewrite must refuse the listing");
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(rewrite_gated_listing(
            xml,
            &std::collections::HashSet::from(["1.0.0".to_string()]),
            "remote",
            "com.example.agegate:widget",
        )
        .is_ok());
    }

    /// When the GA's `lastUpdated` is older than the gate, every listed
    /// version is old enough: the listing is served unchanged with no POM
    /// fetched.
    #[tokio::test]
    async fn old_last_updated_lists_everything_without_pom_probes_4702() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mock = upstream(Some("20240102030405")).await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let meta = get(&state, &key, &format!("{G}/widget/maven-metadata.xml")).await;
        let probed = requested(&mock, &file(OLD, "pom")).await
            || requested(&mock, &file(YOUNG, "pom")).await;
        drop_repo(&pool, id).await;
        assert_eq!(meta.0, StatusCode::OK);
        let xml = String::from_utf8_lossy(&meta.1).to_string();
        assert!(
            xml.contains(&format!("<version>{YOUNG}</version>")),
            "{xml}"
        );
        assert!(
            !probed,
            "no POM fetch when lastUpdated already dates every version"
        );
    }

    /// An upstream serving `body` as this GA's `maven-metadata.xml`, for the
    /// fail-closed cases of #6382.
    async fn upstream_with_metadata(body: Vec<u8>) -> MockServer {
        upstream_with_metadata_at(&format!("{G}/widget/maven-metadata.xml"), body).await
    }

    /// An upstream serving `body` as `path`'s `maven-metadata.xml`.
    async fn upstream_with_metadata_at(path: &str, body: Vec<u8>) -> MockServer {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{path}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .mount(&mock)
            .await;
        mock
    }

    /// `first_seen`: a version seen for the first time just now is young,
    /// whatever the upstream claims; the listing records the observation.
    #[tokio::test]
    async fn first_seen_mode_withholds_a_newly_seen_version_4702() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mock = upstream(None).await;
        let (id, key, dir) = gated_remote(&pool, &mock, "first_seen").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let meta = get(&state, &key, &format!("{G}/widget/maven-metadata.xml")).await;
        let old = get(&state, &key, &file(OLD, "jar")).await;
        let observed: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM age_gate_version_observations WHERE repository_id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap_or(0);
        let _ = sqlx::query("DELETE FROM age_gate_reviews WHERE repository_id = $1")
            .bind(id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM age_gate_version_observations WHERE repository_id = $1")
            .bind(id)
            .execute(&pool)
            .await;
        drop_repo(&pool, id).await;
        let xml = String::from_utf8_lossy(&meta.1).to_string();
        let (_, _, versions) = crate::formats::maven::parse_metadata_versions(&xml).unwrap();
        assert!(
            versions.is_empty(),
            "both versions are first seen now: {xml}"
        );
        assert_eq!(old.0, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert_eq!(observed, 2, "the listing observes both versions");
    }

    /// A Virtual applies its Remote member's gate: the young jar and its
    /// `.sha1` answer the member's 451, the merged metadata lists only the
    /// old version, and the old version downloads.
    #[tokio::test]
    async fn virtual_applies_the_remote_members_gate_4702() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mock = upstream(None).await;
        let (remote_id, _remote_key, dir) =
            gated_remote(&pool, &mock, "upstream_publish_time").await;
        let (virtual_id, virtual_key, _vdir) = tdh::create_repo(&pool, "virtual", "maven").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(remote_id)
        .execute(&pool)
        .await
        .expect("member");
        tdh::publish_repo(&pool, virtual_id).await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);

        let jar = get(&state, &virtual_key, &file(YOUNG, "jar")).await;
        let sha1 = get(
            &state,
            &virtual_key,
            &format!("{}.sha1", file(YOUNG, "jar")),
        )
        .await;
        let old = get(&state, &virtual_key, &file(OLD, "jar")).await;
        let meta = get(
            &state,
            &virtual_key,
            &format!("{G}/widget/maven-metadata.xml"),
        )
        .await;
        let young_jar_fetched = requested(&mock, &file(YOUNG, "jar")).await;
        let _ = sqlx::query("DELETE FROM age_gate_reviews WHERE repository_id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await;
        drop_repo(&pool, virtual_id).await;
        drop_repo(&pool, remote_id).await;

        assert_eq!(
            jar.0,
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            "{}",
            String::from_utf8_lossy(&jar.1)
        );
        assert_eq!(sha1.0, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert!(!young_jar_fetched);
        assert_eq!(old.0, StatusCode::OK);
        assert_eq!(&old.1[..], format!("jar-{OLD}").as_bytes());
        let xml = String::from_utf8_lossy(&meta.1).to_string();
        let (_, _, versions) = crate::formats::maven::parse_metadata_versions(&xml).unwrap();
        assert_eq!(versions, vec![OLD.to_string()], "{xml}");
    }

    /// An upstream GA `com.example.agegate:many` listing `total` versions
    /// `1.0.1 ..`, all deployed in 2024 (POM `Last-Modified`), in a
    /// `maven-metadata.xml` whose `lastUpdated` is a day ago, so dating them
    /// takes POM probes. Returns the mock and the metadata document it serves.
    async fn many_versions_upstream(total: usize) -> (MockServer, String) {
        let mock = MockServer::start().await;
        let old = http_date(
            chrono::DateTime::parse_from_rfc3339("2024-01-02T03:04:05Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
        );
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(
                r"^/com/example/agegate/many/.*\.pom$",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("last-modified", old.as_str())
                    .set_body_string("<project/>"),
            )
            .mount(&mock)
            .await;
        let versions: Vec<String> = (1..=total).map(|i| format!("1.0.{i}")).collect();
        let listed: String = versions
            .iter()
            .map(|v| format!("<version>{v}</version>"))
            .collect();
        let recent = (chrono::Utc::now() - chrono::Duration::days(1))
            .format("%Y%m%d%H%M%S")
            .to_string();
        let upstream_doc = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata><groupId>com.example.agegate</groupId>\
             <artifactId>many</artifactId><versioning><latest>1.0.{total}</latest>\
             <release>1.0.{total}</release><versions>{listed}</versions>\
             <lastUpdated>{recent}</lastUpdated></versioning></metadata>\n"
        );
        Mock::given(method("GET"))
            .and(wm_path(format!("/{G}/many/maven-metadata.xml")))
            .respond_with(ResponseTemplate::new(200).set_body_string(upstream_doc.clone()))
            .mount(&mock)
            .await;
        (mock, upstream_doc)
    }

    /// A GA with more undated versions than one listing probes: the first
    /// listing withholds the oldest undated ones, and its checksum sidecars
    /// and the next download within the memo window hash and serve that same
    /// document (#6284); the next pass after the window probes the withheld
    /// ones instead of the already dated newest ones, so it lists them all.
    #[tokio::test]
    async fn listing_probe_budget_continues_on_the_next_listing_4702() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let total = crate::services::age_gate_maven::LISTING_MAX_POM_PROBES + 6;
        let (mock, upstream_doc) = many_versions_upstream(total).await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let path = format!("{G}/many/maven-metadata.xml");
        let first = get(&state, &key, &path).await;
        let sha1 = get(&state, &key, &format!("{path}.sha1")).await;
        let md5 = get(&state, &key, &format!("{path}.md5")).await;
        let again = get(&state, &key, &path).await;
        // The memo window has passed: the next pass continues dating. Only
        // this test's entry is dropped (a wrong key leaves it in place, and
        // the "lists them all" assertion below then fails).
        crate::services::age_gate_maven::forget_listing(
            &crate::services::age_gate_maven::ListingMemoKey::new(
                id,
                &mock.uri(),
                &path,
                7,
                "upstream_publish_time",
                upstream_doc.as_bytes(),
            ),
        )
        .await;
        let second = get(&state, &key, &path).await;
        let _ = sqlx::query("DELETE FROM age_gate_reviews WHERE repository_id = $1")
            .bind(id)
            .execute(&pool)
            .await;
        drop_repo(&pool, id).await;
        let count = |body: &Bytes| {
            let xml = String::from_utf8_lossy(body).to_string();
            crate::formats::maven::parse_metadata_versions(&xml)
                .unwrap()
                .2
                .len()
        };
        assert_eq!(first.0, StatusCode::OK);
        assert_eq!(
            count(&first.1),
            crate::services::age_gate_maven::LISTING_MAX_POM_PROBES,
            "the first listing dates only its probe budget"
        );
        // #6284: the sidecars describe the body just served, not a second
        // pass that dated more versions.
        assert_eq!(sha1.0, StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(&sha1.1),
            compute_checksum(&first.1, ChecksumType::Sha1),
            "the .sha1 must hash the served body"
        );
        assert_eq!(
            String::from_utf8_lossy(&md5.1),
            compute_checksum(&first.1, ChecksumType::Md5),
            "the .md5 must hash the served body"
        );
        assert_eq!(
            again, first,
            "two downloads in the memo window are identical"
        );
        assert_eq!(
            count(&second.1),
            total,
            "the next listing dates the rest: {}",
            String::from_utf8_lossy(&second.1)
        );
    }

    /// #6284 while a GA is being dated: concurrent requests serve one
    /// document, whose `X-Checksum-*` headers and `.sha1` hash that body, the
    /// response is `no-cache`, and a review decision drops the memo at once,
    /// so a version rejected inside the window is withheld on the next GET.
    #[tokio::test]
    async fn dating_listing_is_consistent_and_follows_review_decisions_6284() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let total = crate::services::age_gate_maven::LISTING_MAX_POM_PROBES + 6;
        let (mock, _) = many_versions_upstream(total).await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let path = format!("{G}/many/maven-metadata.xml");
        let (a, b) = tokio::join!(get(&state, &key, &path), get(&state, &key, &path));
        let sha1 = get(&state, &key, &format!("{path}.sha1")).await;
        let resp = get_response(&state, &key, &path).await;
        let header = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let (h_sha1, h_md5, h_cc) = (
            header(MAVEN_CHECKSUM_SHA1_HEADER),
            header(MAVEN_CHECKSUM_MD5_HEADER),
            header("cache-control"),
        );
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("body");
        // #6786: every version is old, so the ones past the probe budget are
        // withheld only because this pass did not date them: none is queued.
        let reviews_before_decision: i64 =
            sqlx::query_scalar("SELECT count(*) FROM age_gate_reviews WHERE repository_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("count reviews");

        // Reject the newest listed (old, so allowed) version inside the window.
        let newest = format!("1.0.{total}");
        let (user_id, _) = tdh::create_user(&pool).await;
        let review_id: Uuid = sqlx::query_scalar(
            "INSERT INTO age_gate_reviews (repository_id, package_name, package_version, status) \
             VALUES ($1, 'com.example.agegate:many', $2, 'pending') RETURNING id",
        )
        .bind(id)
        .bind(&newest)
        .fetch_one(&pool)
        .await
        .expect("review");
        let rejected = state
            .age_gate_service
            .as_deref()
            .expect("age gate service")
            .reject(review_id, user_id, Some("dtf 6284"))
            .await;
        let after = get(&state, &key, &path).await;

        let _ = sqlx::query("DELETE FROM age_gate_reviews WHERE repository_id = $1")
            .bind(id)
            .execute(&pool)
            .await;
        drop_repo(&pool, id).await;
        tdh::cleanup_user(&pool, user_id).await;

        let lists = |body: &Bytes, v: &str| {
            String::from_utf8_lossy(body).contains(&format!("<version>{v}</version>"))
        };
        assert_eq!(a.0, StatusCode::OK);
        assert!(
            !lists(&a.1, "1.0.1"),
            "the oldest version is past the probe budget, so it is withheld"
        );
        assert_eq!(
            reviews_before_decision, 0,
            "versions past the probe budget are withheld without a pending review"
        );
        assert_eq!(a.1, b.1, "concurrent passes serve one document");
        assert_eq!(body, a.1, "the memo serves that document");
        assert_eq!(
            String::from_utf8_lossy(&sha1.1),
            compute_checksum(&a.1, ChecksumType::Sha1)
        );
        assert_eq!(
            h_sha1.as_deref(),
            Some(compute_checksum(&body, ChecksumType::Sha1).as_str())
        );
        assert_eq!(
            h_md5.as_deref(),
            Some(compute_checksum(&body, ChecksumType::Md5).as_str())
        );
        assert_eq!(
            h_cc.as_deref(),
            Some("no-cache"),
            "partially dated: no-cache"
        );
        assert!(
            lists(&a.1, &newest),
            "{newest} is listed before the decision"
        );
        rejected.expect("reject");
        assert_eq!(after.0, StatusCode::OK);
        assert!(
            !lists(&after.1, &newest),
            "the rejection shows on the next GET: {}",
            String::from_utf8_lossy(&after.1)
        );
    }

    /// Through a Virtual whose only member is that Remote, with the member's
    /// memo and the merge cache gone before the sidecar request (the windows
    /// ran out): the sidecar dates nothing new, so its `.sha1` still hashes
    /// the served merge, its merge is not cached, and the next listing dates
    /// the rest (#6284).
    #[tokio::test]
    async fn virtual_metadata_checksum_matches_a_listing_still_being_dated_6284() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let total = crate::services::age_gate_maven::LISTING_MAX_POM_PROBES + 6;
        let (mock, upstream_doc) = many_versions_upstream(total).await;
        let (remote_id, _remote_key, dir) =
            gated_remote(&pool, &mock, "upstream_publish_time").await;
        let (virtual_id, virtual_key, _vdir) = tdh::create_repo(&pool, "virtual", "maven").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(remote_id)
        .execute(&pool)
        .await
        .expect("member");
        tdh::publish_repo(&pool, virtual_id).await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let path = format!("{G}/many/maven-metadata.xml");
        let cache_key = (
            virtual_id,
            "com.example.agegate".to_string(),
            "many".to_string(),
        );
        let member_memo = crate::services::age_gate_maven::ListingMemoKey::new(
            remote_id,
            &mock.uri(),
            &path,
            7,
            "upstream_publish_time",
            upstream_doc.as_bytes(),
        );

        let meta = get(&state, &virtual_key, &path).await;
        crate::services::age_gate_maven::forget_listing(&member_memo).await;
        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&cache_key).await;
        let sha1 = get(&state, &virtual_key, &format!("{path}.sha1")).await;
        let cached_after_sidecar = VIRTUAL_MAVEN_METADATA_CACHE.get(&cache_key).await;
        let next = get(&state, &virtual_key, &path).await;
        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&cache_key).await;
        crate::services::age_gate_maven::forget_listing(&member_memo).await;
        let _ = sqlx::query("DELETE FROM age_gate_reviews WHERE repository_id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await;
        drop_repo(&pool, virtual_id).await;
        drop_repo(&pool, remote_id).await;

        let listed = |body: &Bytes| {
            let xml = String::from_utf8_lossy(body).to_string();
            crate::formats::maven::parse_metadata_versions(&xml)
                .unwrap()
                .2
                .len()
        };
        assert_eq!(meta.0, StatusCode::OK);
        assert_eq!(
            listed(&meta.1),
            crate::services::age_gate_maven::LISTING_MAX_POM_PROBES
        );
        assert_eq!(sha1.0, StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(&sha1.1),
            compute_checksum(&meta.1, ChecksumType::Sha1),
            "the .sha1 hashes the served merge"
        );
        assert!(
            cached_after_sidecar.is_none(),
            "a sidecar's merge is not cached"
        );
        assert_eq!(listed(&next.1), total, "the next listing dates the rest");
    }

    /// A spelling of the young jar's path that does not parse as a Maven
    /// coordinate (a dot segment) never reaches the upstream.
    #[tokio::test]
    async fn dot_segment_spelling_of_a_young_file_is_not_fetched_4702() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mock = upstream(None).await;
        let (id, key, dir) = gated_remote(&pool, &mock, "upstream_publish_time").await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let spelled = format!("{G}/widget/{YOUNG}/x/../widget-{YOUNG}.jar");
        let (status, _) = get(&state, &key, &spelled).await;
        let fetched = requested(&mock, &file(YOUNG, "jar")).await;
        drop_repo(&pool, id).await;
        assert_ne!(status, StatusCode::OK);
        assert!(!fetched, "the young jar must not be fetched upstream");
    }

    /// Without the gate nothing changes: the young version downloads and is
    /// listed (the control for the tests above).
    #[tokio::test]
    async fn ungated_remote_serves_everything_4702() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mock = upstream(None).await;
        let (id, key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(id)
            .execute(&pool)
            .await
            .expect("upstream");
        tdh::publish_repo(&pool, id).await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let jar = get(&state, &key, &file(YOUNG, "jar")).await;
        let meta = get(&state, &key, &format!("{G}/widget/maven-metadata.xml")).await;
        drop_repo(&pool, id).await;
        assert_eq!(jar.0, StatusCode::OK);
        assert!(String::from_utf8_lossy(&meta.1).contains(&format!("<version>{YOUNG}</version>")));
    }

    /// #6382 control: without the gate an unparseable upstream document is
    /// still served verbatim; only a gated listing needs to fail closed.
    #[tokio::test]
    async fn ungated_remote_serves_unparseable_metadata_6382() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body = b"<metadata><versioning><versions><version>2.0.0</version></versions></versioning></metadata>\n".to_vec();
        let mock = upstream_with_metadata(body.clone()).await;
        let (id, key, dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(id)
            .execute(&pool)
            .await
            .expect("upstream");
        tdh::publish_repo(&pool, id).await;
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), dir.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy_and_age_gate(pool.clone(), dir.to_str().unwrap(), proxy);
        let (status, served) = get(&state, &key, &format!("{G}/widget/maven-metadata.xml")).await;
        drop_repo(&pool, id).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(served, Bytes::from(body));
    }
}

/// Archives with two entries at one path (see `services::archive_entry_paths`):
/// the format's reader takes the first copy and the scan extractor keeps the
/// last, so the gate establishes no identity for them.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod duplicate_entry_tests {
    use super::*;
    use crate::api::handlers::proxy_helpers::{identities_for_test, ProxyScanIdentity};
    use crate::api::handlers::test_db_helpers as dup_tdh;
    use crate::models::repository::RepositoryFormat as DupFormat;
    #[allow(unused_imports)]
    use crate::services::archive_entry_paths::test_support::{
        tar_bz2_with, tar_gz_with, tar_with, tar_zst_with, zip_with,
    };

    fn proxy_for_test() -> (
        tempfile::TempDir,
        std::sync::Arc<crate::services::proxy_service::ProxyService>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let proxy = dup_tdh::build_proxy_service_with_fs(
            dup_tdh::lazy_pool(),
            dir.path().to_str().unwrap(),
        );
        (dir, proxy)
    }

    fn established(identity: &ProxyScanIdentity) -> bool {
        matches!(identity, ProxyScanIdentity::Established(_))
    }

    fn unestablished(identity: &ProxyScanIdentity) -> bool {
        matches!(identity, ProxyScanIdentity::Unestablished)
    }

    #[tokio::test]
    async fn a_jar_with_two_pom_properties_entries_is_not_established() {
        let (_dir, proxy) = proxy_for_test();
        let coordinate = JvmArchiveCoordinate {
            group_id: "org.demo".to_string(),
            artifact_id: "demo".to_string(),
            version: "1.0.0".to_string(),
        };
        let file = MavenScannedArchive {
            proxy: &proxy,
            upstream_url: "http://upstream.invalid",
            coordinate: Some(&coordinate),
            sidecar: std::sync::Mutex::new(None),
        };
        let entry = "META-INF/maven/org.demo/demo/pom.properties";
        let good: &[u8] = b"groupId=org.demo\nartifactId=demo\nversion=1.0.0\n";
        let other: &[u8] = b"groupId=org.demo\nartifactId=demo\nversion=0.1.0\n";
        let check =
            |bytes: &[u8]| identities_for_test(&file, DupFormat::Maven, "demo-1.0.0.jar", bytes);
        let normalised = zip_with(&[
            (entry, good),
            ("org/demo/A.class", b"x"),
            (&format!("./{entry}"), other),
        ]);
        let repeated = zip_with(&[(entry, other), (entry, good)]);
        for dup in [normalised, repeated] {
            let (own, gate) = check(&dup);
            assert!(established(&own));
            assert!(unestablished(&gate));
        }
        let single = zip_with(&[(entry, good), ("org/demo/A.class", b"x")]);
        assert!(established(&check(&single).1));
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod hosted_serve_verification_4989_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    /// #4989 (#4323 remainder): the hosted Maven download verifies the stored bytes against the
    /// row. A corrupt object is the 502 `STORED_OBJECT_INTEGRITY` with none of
    /// its bytes, not a 200 under the checksum it was uploaded with.
    #[tokio::test]
    async fn hosted_download_refuses_a_corrupt_object_4989() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        tdh::seed_corrupt_artifact(
            &fx,
            "com/example/v4989/1.0/v4989-1.0.jar",
            "v4989",
            "1.0",
            "application/java-archive",
            b"stored bytes 4989",
            b"stored bytes 498X",
        )
        .await;
        let key = fx.repo_key.clone();
        let send = |req| tdh::send(fx.router_with_auth(super::router()), req);
        let (get_0, body_0) = send(tdh::get(format!(
            "/{key}/com/example/v4989/1.0/v4989-1.0.jar"
        )))
        .await;
        let (head_0, _) = send(tdh::head(format!(
            "/{key}/com/example/v4989/1.0/v4989-1.0.jar"
        )))
        .await;
        fx.teardown().await;
        tdh::assert_integrity_refusal(get_0, &body_0, b"stored bytes 498X");
        assert_eq!(head_0, StatusCode::OK, "a HEAD reads and verifies nothing");
    }
}

/// #6345: age-gate decisions drop the Virtual GA merge cache, locally and on
/// every replica.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod virtual_merge_gate_invalidation_6345_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::cache_invalidation::{
        age_gate_decision_changed_payload, handle_notification_payload, parse_invalidation_payload,
        CacheInvalidationHandles, InvalidationEvent, AGE_GATE_INVALIDATION_CHANNEL,
    };

    fn ga_key(virtual_id: Uuid) -> VirtualMetadataCacheKey {
        (
            virtual_id,
            "com.example.gate6345".to_string(),
            format!("a-{}", Uuid::new_v4()),
        )
    }

    async fn warm(key: &VirtualMetadataCacheKey) {
        VIRTUAL_MAVEN_METADATA_CACHE
            .insert(key.clone(), Some(Bytes::from_static(b"<metadata/>")))
            .await;
    }

    async fn cached(key: &VirtualMetadataCacheKey) -> bool {
        VIRTUAL_MAVEN_METADATA_CACHE.get(key).await.is_some()
    }

    async fn add_member(pool: &PgPool, virtual_id: Uuid, member_id: Uuid) {
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(member_id)
        .execute(pool)
        .await
        .expect("add virtual member");
    }

    /// A decision on a gated Remote drops the merges of the Virtual over it
    /// and of a Virtual nesting that one, keeps an unrelated Virtual's, and
    /// publishes the same Virtuals to the other replicas.
    #[tokio::test]
    async fn decision_drops_merges_of_every_virtual_reaching_the_member() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (remote, _, _) = tdh::create_repo(&pool, "remote", "maven").await;
        let (inner, _, _) = tdh::create_repo(&pool, "virtual", "maven").await;
        let (outer, _, _) = tdh::create_repo(&pool, "virtual", "maven").await;
        let (other, _, _) = tdh::create_repo(&pool, "virtual", "maven").await;
        let (other_member, _, _) = tdh::create_repo(&pool, "remote", "maven").await;
        add_member(&pool, inner, remote).await;
        add_member(&pool, outer, inner).await;
        add_member(&pool, other, other_member).await;

        let (k_inner, k_outer, k_other) = (ga_key(inner), ga_key(outer), ga_key(other));
        for k in [&k_inner, &k_outer, &k_other] {
            warm(k).await;
        }

        let mut listener = sqlx::postgres::PgListener::connect_with(&pool)
            .await
            .expect("listener");
        listener
            .listen(AGE_GATE_INVALIDATION_CHANNEL)
            .await
            .expect("listen");

        crate::services::age_gate_service::invalidate_decision_memos(&pool, remote)
            .settle()
            .await;

        assert!(
            !cached(&k_inner).await,
            "the Virtual over the member keeps a stale merge"
        );
        assert!(
            !cached(&k_outer).await,
            "the nesting Virtual keeps a stale merge"
        );
        assert!(
            cached(&k_other).await,
            "an unrelated Virtual's merge must stay"
        );

        // The other replicas are told the same Virtuals.
        let published = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let n = listener.recv().await.expect("notification");
                if let Ok(InvalidationEvent::AgeGateDecisionChanged {
                    repo_id,
                    virtual_ids,
                }) = parse_invalidation_payload(n.payload())
                {
                    if repo_id == remote {
                        return virtual_ids;
                    }
                }
            }
        })
        .await
        .expect("the decision must be published on the age gate channel");
        let mut published = published.expect("the reaching Virtuals were listed");
        published.sort();
        let mut expected = vec![inner, outer];
        expected.sort();
        assert_eq!(published, expected);

        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&k_other).await;
    }

    /// A client that disconnects right after the decision commits drops the
    /// handler future. The event, the repository's memos and the merge epoch
    /// must already be done by then, and the spawned merge drop must still
    /// finish. Polled by hand on this single-threaded runtime: the future is
    /// dropped the moment the event is out, before the spawned task has run.
    #[tokio::test]
    async fn decision_survives_its_request_future_being_dropped() {
        use crate::services::age_gate_maven::{memo_listing, remember_listing, ListingMemoKey};
        use crate::services::age_gate_service::AgeGateService;
        use crate::services::event_bus::EventBus;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (remote, _, _) = tdh::create_repo(&pool, "remote", "maven").await;
        let (virt, _, _) = tdh::create_repo(&pool, "virtual", "maven").await;
        add_member(&pool, virt, remote).await;
        let (reviewer, _) = tdh::create_user(&pool).await;
        let review: Uuid = sqlx::query_scalar(
            "INSERT INTO age_gate_reviews (repository_id, package_name, package_version, status) \
             VALUES ($1, 'com.example.gate6345:widget', '2.0.0', 'approved') RETURNING id",
        )
        .bind(remote)
        .fetch_one(&pool)
        .await
        .expect("review row");

        let merge = ga_key(virt);
        warm(&merge).await;
        let listing = ListingMemoKey::new(
            remote,
            "http://up/",
            "com/example/gate6345/widget/maven-metadata.xml",
            7,
            "upstream_publish_time",
            b"<metadata/>",
        );
        remember_listing(listing.clone(), Bytes::from_static(b"listing")).await;

        let bus = Arc::new(EventBus::new(16));
        let mut events = bus.subscribe();
        let svc = AgeGateService::new(pool.clone(), bus);
        let epoch_before = virtual_metadata_epoch();

        let mut decision = Box::pin(svc.reject(review, reviewer, Some("dtf #6345")));
        let emitted = loop {
            if let std::task::Poll::Ready(r) = futures::poll!(decision.as_mut()) {
                panic!(
                    "the decision finished before it could be dropped (ok: {})",
                    r.is_ok()
                );
            }
            if let Ok(event) = events.try_recv() {
                break event;
            }
            tokio::task::yield_now().await;
        };
        drop(decision);

        assert_eq!(emitted.event_type, "age_gate.rejected");
        assert!(
            memo_listing(&listing).await.is_none(),
            "the listing memo survived"
        );
        assert!(
            virtual_metadata_epoch() > epoch_before,
            "the merge epoch did not move"
        );

        // The spawned drop outlives the request future.
        let dropped = tokio::time::timeout(Duration::from_secs(10), async {
            while cached(&merge).await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            dropped.is_ok(),
            "the Virtual's merge survived a dropped request"
        );
    }

    fn handles() -> CacheInvalidationHandles {
        let pool = PgPool::connect_lazy("postgresql://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool");
        CacheInvalidationHandles {
            repo_cache: Arc::new(tokio::sync::RwLock::new(Default::default())),
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(Default::default())),
            permission_service: Arc::new(
                crate::services::permission_service::PermissionService::new(pool),
            ),
            npm_packument_cache: None,
            cargo_index_cache: None,
        }
    }

    /// The receiving replica drops exactly the listed Virtuals' merges, and
    /// every merge when the list is absent.
    #[tokio::test]
    async fn received_decision_drops_the_listed_virtuals_merges() {
        let (hit, keep) = (Uuid::new_v4(), Uuid::new_v4());
        let (k_hit, k_keep) = (ga_key(hit), ga_key(keep));
        warm(&k_hit).await;
        warm(&k_keep).await;

        let payload = age_gate_decision_changed_payload(Uuid::new_v4(), Some(vec![hit]));
        handle_notification_payload(&handles(), &payload).await;
        assert!(!cached(&k_hit).await, "a listed Virtual keeps its merge");
        assert!(cached(&k_keep).await, "an unlisted Virtual loses its merge");

        let payload = age_gate_decision_changed_payload(Uuid::new_v4(), None);
        handle_notification_payload(&handles(), &payload).await;
        assert!(
            !cached(&k_keep).await,
            "an unlisted set must drop every merge"
        );
    }

    /// A merge whose fan-out overlapped a decision is not kept: it may have
    /// read the gate state from before the decision.
    #[tokio::test]
    async fn merge_started_before_a_decision_is_not_kept() {
        let key = ga_key(Uuid::new_v4());
        let before = virtual_metadata_epoch();
        forget_virtual_metadata_merges(Some(&[Uuid::new_v4()]));
        keep_virtual_metadata_merge(key.clone(), Some(Bytes::from_static(b"<old/>")), before).await;
        assert!(!cached(&key).await, "a pre-decision merge was cached");

        // Without a decision in between, the merge is kept. Retried in case
        // another test in this process bumps the epoch meanwhile.
        let mut kept = false;
        for _ in 0..5 {
            let epoch = virtual_metadata_epoch();
            keep_virtual_metadata_merge(key.clone(), Some(Bytes::from_static(b"<new/>")), epoch)
                .await;
            if cached(&key).await {
                kept = true;
                break;
            }
        }
        assert!(
            kept,
            "a merge with no decision during its fan-out must be kept"
        );
        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&key).await;
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod maven_delete_cache_broadcast_6606_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::cache_invalidation::{
        handle_notification_payload, maven_metadata_invalidation_payloads,
        parse_invalidation_payload, CacheInvalidationHandles, InvalidationEvent,
        FORMAT_INDEX_INVALIDATION_CHANNEL,
    };

    async fn warm_generation(repo_id: Uuid, group: &str, artifact: &str) {
        MAVEN_METADATA_CACHE
            .insert(
                (repo_id, group.to_string(), artifact.to_string()),
                Arc::new(MavenMetadataCacheEntry {
                    versions: vec!["1.0.0".to_string(), "2.0.0".to_string()],
                    held: Vec::new(),
                    last_updated_at: None,
                }),
            )
            .await;
    }

    async fn generation_cached(repo_id: Uuid, group: &str, artifact: &str) -> bool {
        MAVEN_METADATA_CACHE
            .get(&(repo_id, group.to_string(), artifact.to_string()))
            .await
            .is_some()
    }

    fn merge_key(virtual_id: Uuid, artifact: &str) -> VirtualMetadataCacheKey {
        (
            virtual_id,
            "com.example.del6606".to_string(),
            artifact.to_string(),
        )
    }

    async fn warm_merge(key: &VirtualMetadataCacheKey) {
        VIRTUAL_MAVEN_METADATA_CACHE
            .insert(key.clone(), Some(Bytes::from_static(b"<metadata/>")))
            .await;
    }

    async fn merge_cached(key: &VirtualMetadataCacheKey) -> bool {
        VIRTUAL_MAVEN_METADATA_CACHE.get(key).await.is_some()
    }

    fn handles() -> CacheInvalidationHandles {
        let pool = PgPool::connect_lazy("postgresql://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool");
        CacheInvalidationHandles {
            repo_cache: Arc::new(tokio::sync::RwLock::new(Default::default())),
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(Default::default())),
            permission_service: Arc::new(
                crate::services::permission_service::PermissionService::new(pool),
            ),
            npm_packument_cache: None,
            cargo_index_cache: None,
        }
    }

    /// The receiving replica drops the deleted GA's generated metadata and
    /// the listed Virtuals' merges, and keeps everything else (#6606).
    #[tokio::test]
    async fn received_maven_delete_event_drops_generation_and_listed_merges_6606() {
        let (repo, other_repo) = (Uuid::new_v4(), Uuid::new_v4());
        let artifact = format!("a-{}", Uuid::new_v4());
        let group = "com.example.del6606";
        warm_generation(repo, group, &artifact).await;
        warm_generation(other_repo, group, &artifact).await;
        let (hit, keep) = (Uuid::new_v4(), Uuid::new_v4());
        let (k_hit, k_keep) = (merge_key(hit, &artifact), merge_key(keep, &artifact));
        warm_merge(&k_hit).await;
        warm_merge(&k_keep).await;

        for payload in maven_metadata_invalidation_payloads(
            repo,
            &[(group.to_string(), artifact.clone())],
            Some(vec![hit]),
        ) {
            handle_notification_payload(&handles(), &payload).await;
        }

        assert!(!generation_cached(repo, group, &artifact).await);
        assert!(generation_cached(other_repo, group, &artifact).await);
        assert!(
            !merge_cached(&k_hit).await,
            "a listed Virtual keeps its merge"
        );
        assert!(
            merge_cached(&k_keep).await,
            "an unlisted Virtual lost its merge"
        );
        MAVEN_METADATA_CACHE
            .invalidate(&(other_repo, group.to_string(), artifact.clone()))
            .await;
        VIRTUAL_MAVEN_METADATA_CACHE.invalidate(&k_keep).await;
    }

    /// #6606: a delete drops this replica's generated metadata and the merges
    /// of every Virtual reaching the repository (the merges were not dropped
    /// at all before), and publishes the same to the other replicas, which
    /// used to keep listing the removed version for up to 60 s.
    #[tokio::test]
    async fn delete_drops_local_caches_and_tells_the_other_replicas_6606() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (member, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (virtual_id, _, _) = tdh::create_repo(&pool, "virtual", "maven").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(member)
        .execute(&pool)
        .await
        .expect("virtual member");
        let artifact = format!("a-{}", Uuid::new_v4());
        let group = "com.example.del6606";
        warm_generation(member, group, &artifact).await;
        let k_virtual = merge_key(virtual_id, &artifact);
        warm_merge(&k_virtual).await;

        let mut listener = sqlx::postgres::PgListener::connect_with(&pool)
            .await
            .expect("listener");
        listener
            .listen(FORMAT_INDEX_INVALIDATION_CHANNEL)
            .await
            .expect("listen");

        invalidate_maven_caches_after_delete(
            &pool,
            member,
            &[(group.to_string(), artifact.clone())],
        )
        .await;
        let local_generation = generation_cached(member, group, &artifact).await;
        let local_merge = merge_cached(&k_virtual).await;

        let published = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let n = listener.recv().await.expect("notification");
                if let Ok(InvalidationEvent::MavenMetadataInvalidated {
                    repo_id,
                    gas,
                    virtual_ids,
                }) = parse_invalidation_payload(n.payload())
                {
                    if repo_id == member {
                        return (gas, virtual_ids);
                    }
                }
            }
        })
        .await;
        for id in [virtual_id, member] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }

        assert!(!local_generation, "the generated metadata is kept locally");
        assert!(!local_merge, "the Virtual's merge is kept locally");
        let (gas, virtual_ids) = published.expect("no invalidation reached the other replicas");
        assert_eq!(gas, [(group.to_string(), artifact)]);
        assert_eq!(virtual_ids, Some(vec![virtual_id]));
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod curation_version_order_tests {
    use crate::api::handlers::test_db_helpers::{self as tdh, assert_block_rule_covers_prerelease};
    use axum::http::StatusCode;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PRERELEASE: &str = "2.15.0-rc1";
    const RELEASE: &str = "2.15.0";

    fn jar(version: &str) -> String {
        format!("/com/acme/widget/{version}/widget-{version}.jar")
    }

    /// GHSA-483p-hm66-v5qh, from the client's request to the bytes: a Remote
    /// whose upstream has a release and its pre-release serves only the
    /// release, under a block rule below it and under an allow rule from it.
    #[tokio::test]
    async fn a_curated_remote_serves_only_the_versions_its_rules_admit() {
        for rules in [
            &[("< 2.15.0", "block", 10)][..],
            &[(">= 2.15.0", "allow", 10), ("*", "block", 20)],
        ] {
            let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
                return;
            };
            let server = MockServer::start().await;
            for version in [PRERELEASE, RELEASE] {
                Mock::given(method("GET"))
                    .and(path(jar(version)))
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(version.as_bytes()))
                    .mount(&server)
                    .await;
            }
            let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
            for &(constraint, action, priority) in rules {
                fx.add_curation_rule("com.acme:widget", constraint, action, priority)
                    .await;
            }

            let mut got = Vec::new();
            for version in [PRERELEASE, RELEASE] {
                let uri = format!("/{}{}", fx.repo_key, jar(version));
                let app = tdh::router_anon(super::router(), state.clone());
                let (status, body) = tdh::send(app, tdh::get(uri)).await;
                got.push((status, String::from_utf8_lossy(&body).into_owned()));
            }
            let fetched: Vec<String> = server
                .received_requests()
                .await
                .expect("request recording is on")
                .iter()
                .map(|r| r.url.path().to_string())
                .collect();
            fx.drop_curation_rules().await;
            fx.teardown().await;

            assert_eq!(got[0].0, StatusCode::FORBIDDEN, "{rules:?}: {got:?}");
            assert!(got[0].1.contains("curation_blocked"), "{rules:?}: {got:?}");
            assert_eq!(
                got[1],
                (StatusCode::OK, RELEASE.to_string()),
                "{rules:?}: the release is still served"
            );
            assert!(
                !fetched.contains(&jar(PRERELEASE)),
                "{rules:?}: a refused version is not fetched upstream: {fetched:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_block_rule_below_a_release_covers_its_prereleases() {
        assert_block_rule_covers_prerelease(
            "maven",
            super::router,
            "com.acme:widget",
            |key, version| format!("/{key}/com/acme/widget/{version}/widget-{version}.jar"),
            RELEASE,
            PRERELEASE,
        )
        .await;
    }
}

// GHSA-2f3m-rx6c-qp6f: a file under a release version whose extension the
// cache classifier does not list (`.hpi`, a CycloneDX `.json`, an `.xml`) is a
// release coordinate to the trash guard, not a mutable index.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod trashed_unlisted_extension_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    async fn swap(leaf: &str) -> tdh::TrashedRepublish {
        republish(&format!("com/example/app/1.0/{leaf}"), "swapped!").await
    }

    /// Publish `path`, trash it, and publish it again with bytes marked
    /// `second` (the original's marker is `original`, so `"original"` means
    /// identical bytes).
    async fn republish(path: &str, second: &str) -> tdh::TrashedRepublish {
        republish_with(path, second, false).await
    }

    /// [`republish`] with the trash row reclaimed by storage GC first.
    async fn republish_reclaimed(path: &str, second: &str) -> tdh::TrashedRepublish {
        republish_with(path, second, true).await
    }

    async fn republish_with(path: &str, second: &str, reclaim: bool) -> tdh::TrashedRepublish {
        let fx = tdh::Fixture::setup("local", "maven")
            .await
            .expect("database required");
        let uri = format!("/{}/{path}", fx.repo_key);
        let original = format!("original-trashed-bytes-of-{path}");
        let swapped = format!("{second}-trashed-bytes-of-{path}");
        let outcome = tdh::republish_after_trash(
            &fx,
            super::router,
            &|body| tdh::put(uri.clone(), bytes::Bytes::copy_from_slice(body)),
            (original.as_bytes(), swapped.as_bytes()),
            reclaim,
        )
        .await;
        fx.teardown().await;
        outcome
    }

    /// The paths the trash guard leaves rewritable still answer 2xx through
    /// the handler (GHSA-2f3m-rx6c-qp6f round 2): a trashed release file
    /// with its own bytes comes back, and a trashed `-SNAPSHOT` file or
    /// `maven-metadata.xml` takes other bytes.
    #[tokio::test]
    async fn trashed_release_with_own_bytes_and_mutable_paths_republish() {
        for (path, second) in [
            ("com/example/app/1.0/app-1.0.hpi", "original"),
            (
                "com/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.hpi",
                "swapped!",
            ),
            (
                "com/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar",
                "swapped!",
            ),
            ("com/example/app/maven-metadata.xml", "swapped!"),
        ] {
            let outcome = republish(path, second).await;
            assert!(outcome.status.is_success(), "{path}: {outcome:?}");
        }
    }

    /// GHSA-2f3m-rx6c-qp6f: after storage GC removes the trash row, a
    /// release file still takes only its own bytes, while a `-SNAPSHOT`
    /// file and `maven-metadata.xml` take other bytes, as in the trash.
    #[tokio::test]
    async fn reclaimed_release_is_reserved_and_mutable_paths_are_not() {
        for (path, second, reserved) in [
            ("com/example/app/1.0/app-1.0.jar", "swapped!", true),
            ("com/example/app/1.0/app-1.0.jar", "original", false),
            (
                "com/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar",
                "swapped!",
                false,
            ),
            ("com/example/app/maven-metadata.xml", "swapped!", false),
        ] {
            let outcome = republish_reclaimed(path, second).await;
            assert_eq!(outcome.tombstones, 0, "{path}: {outcome:?}");
            if reserved {
                assert_eq!(
                    outcome.status,
                    axum::http::StatusCode::CONFLICT,
                    "{path}: {outcome:?}"
                );
                assert_eq!(outcome.swapped_copies, 0, "{path}: {outcome:?}");
            } else {
                assert!(outcome.status.is_success(), "{path}: {outcome:?}");
            }
        }
    }

    /// A listed extension, refused before the fix too.
    #[tokio::test]
    async fn trashed_jar_swap_is_refused() {
        swap("app-1.0.jar").await.assert_refused_untouched();
    }

    #[tokio::test]
    async fn trashed_hpi_swap_is_refused() {
        swap("app-1.0.hpi").await.assert_refused_untouched();
    }

    #[tokio::test]
    async fn trashed_cyclonedx_json_swap_is_refused() {
        swap("app-1.0-cyclonedx.json")
            .await
            .assert_refused_untouched();
    }

    #[tokio::test]
    async fn trashed_xml_swap_is_refused() {
        swap("app-1.0.xml").await.assert_refused_untouched();
    }
}

/// #6974: a hosted version index comes from the live rows, never from the
/// copy a client stored. `mvn deploy` writes that copy from the index it read
/// before its own deploy, so each test runs a client's read, the change it
/// misses and the client's write in that order through the router.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod metadata_races_6974_tests {
    use super::*;
    use crate::api::handlers::repositories::{delete_artifact, DeleteArtifactQuery};
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::extract::Query;

    const GROUP: &str = "com/example/race6974";
    const SNAP_DIR: &str = "com/example/race6974/lib/1.0.0-SNAPSHOT";
    const BUILD_1: &str = "lib-1.0.0-20261201.100000-1";
    const BUILD_2: &str = "lib-1.0.0-20261202.100000-2";

    fn pom(version: &str) -> Bytes {
        Bytes::from(format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>com.example.race6974</groupId>\
             <artifactId>lib</artifactId><version>{version}</version></project>"
        ))
    }

    /// The GA index a deploy plugin uploads: what it read, plus its version.
    fn client_index(read: &[String], deployed: &str) -> Bytes {
        let versions: String = read
            .iter()
            .map(String::as_str)
            .chain([deployed])
            .map(|v| format!("<version>{v}</version>"))
            .collect();
        Bytes::from(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><metadata><groupId>com.example.race6974</groupId>\
             <artifactId>lib</artifactId><versioning><latest>{deployed}</latest>\
             <release>{deployed}</release><versions>{versions}</versions>\
             <lastUpdated>20261201000000</lastUpdated></versioning></metadata>"
        ))
    }

    /// The SNAPSHOT version index a deploy plugin uploads for one build.
    fn client_snapshot_index(ts: &str, build: u32) -> Bytes {
        let lu = ts.replace('.', "");
        Bytes::from(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><metadata><groupId>com.example.race6974</groupId>\
             <artifactId>lib</artifactId><version>1.0.0-SNAPSHOT</version><versioning>\
             <snapshot><timestamp>{ts}</timestamp><buildNumber>{build}</buildNumber></snapshot>\
             <lastUpdated>{lu}</lastUpdated><snapshotVersions>\
             <snapshotVersion><extension>jar</extension><value>1.0.0-{ts}-{build}</value>\
             <updated>{lu}</updated></snapshotVersion></snapshotVersions></versioning></metadata>"
        ))
    }

    async fn put(fx: &tdh::Fixture, path: &str, body: Bytes) {
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(app, tdh::put(format!("/{}/{path}", fx.repo_key), body)).await;
        assert_eq!(status, StatusCode::CREATED, "PUT {path}");
    }

    /// Migration 510: a file an old release stored without its coordinates is
    /// listed again. The index is built from them, so without the backfill the
    /// upload would silently leave `maven-metadata.xml`. Runs on temporary
    /// tables, so no other test's rows are touched.
    #[tokio::test]
    async fn rows_without_coordinates_are_backfilled_6974() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // A connection of its own: the file commits, so it cannot run inside a
        // transaction, and the temporary tables go with the session.
        let mut conn = pool.acquire().await.expect("connection").detach();
        sqlx::raw_sql(
            "CREATE TEMP TABLE repositories (id INT PRIMARY KEY, format TEXT); \
             CREATE TEMP TABLE artifacts (id UUID PRIMARY KEY, repository_id INT, path TEXT, \
                 version VARCHAR(255)); \
             CREATE TEMP TABLE artifact_metadata (artifact_id UUID UNIQUE NOT NULL \
                 REFERENCES artifacts(id) ON DELETE CASCADE, format TEXT, \
                 metadata JSONB NOT NULL, properties JSONB DEFAULT '{}'); \
             INSERT INTO repositories VALUES (1, 'maven'), (2, 'gradle'), (3, 'generic'); \
             INSERT INTO artifacts SELECT lpad(n::text, 32, '0')::uuid, repo, path, version \
             FROM (VALUES \
                 (1, 1, 'com/acme/lib/1.0/lib-1.0.jar', 'acme'), \
                 (2, 2, '/com/acme/lib/1.1/lib-1.1-src.tar.gz', NULL), \
                 (3, 1, 'com/acme/lib/2.0-SNAPSHOT/lib-2.0-20260101.120000-1.pom', '2.0-SNAPSHOT'), \
                 (4, 1, 'com/acme/lib/3.0/lib-3.0.jar', '3.0'), \
                 (5, 1, 'com/acme/lib/4.0/lib-4.0.jar', '4.0'), \
                 (6, 1, 'com/acme/lib/1.0/lib-1.0.jar.sha1', 'x'), \
                 (7, 1, 'docs/a/b/readme.txt', 'x'), \
                 (8, 1, 'com/acme/lib/maven-metadata.xml', 'x'), \
                 (9, 3, 'com/acme/lib/1.0/lib-1.0.jar', 'x'), \
                 (10, 1, repeat('g/', 1000) || 'lib/1.0/lib-1.0.jar', 'x'), \
                 (11, 1, 'com/acme/a.b_c/1.0/a.b_c-1.0.jar', NULL), \
                 (12, 1, 'com/acme/axb_c/1.0/a.b_c-1.0.jar', 'x'), \
                 (13, 1, 'com/acme/sbt-foo_2.12_1.0/2.0.4/sbt-foo-2.0.4.jar', 'com'), \
                 (14, 1, 'com/acme/lib/1.0/lib-1.00.jar', 'x'), \
                 (15, 1, 'com/acme/lib/1.0/lib-1.0-.jar', 'x'), \
                 (16, 1, 'com/acme/lib/5.0/lib-5.0.tar.gz', NULL), \
                 (17, 1, 'com/acme/sbt-foo_2.12/1.0-SNAPSHOT/sbt-foo-1.0-20260101.120000-12-tests.jar', NULL), \
                 (18, 1, 'com/acme/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT-sources.jar', NULL)) \
                 AS v (n, repo, path, version); \
             INSERT INTO artifact_metadata (artifact_id, format, metadata, properties) \
             SELECT lpad(n::text, 32, '0')::uuid, 'maven', m::jsonb, p::jsonb FROM (VALUES \
                 (4, '{\"groupId\": \"kept\", \"artifactId\": \"kept\"}', '{}'), \
                 (5, '{\"note\": 1}', '{\"k\": \"v\"}')) AS v (n, m, p);",
        )
        .execute(&mut conn)
        .await
        .expect("fixture");

        const MIGRATION: &str =
            include_str!("../../../migrations/510_maven_missing_coordinates.sql");
        for run in 1..=2 {
            sqlx::raw_sql(MIGRATION)
                .execute(&mut conn)
                .await
                .unwrap_or_else(|e| panic!("run {run}: {e}"));
        }

        type Row = (i32, i32, String, Option<String>, Option<serde_json::Value>);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT right(a.id::text, 4)::int, a.repository_id, a.path, a.version::text, \
                 am.metadata || jsonb_build_object('props', am.properties) \
             FROM artifacts a LEFT JOIN artifact_metadata am ON am.artifact_id = a.id ORDER BY a.id",
        )
        .fetch_all(&mut conn)
        .await
        .expect("read back");
        assert_eq!(rows.len(), 18);

        // The upload's own parser says what a repaired row has to hold.
        let mut repaired = Vec::new();
        for (id, repo, path, version, metadata) in rows {
            if id == 4 {
                let kept =
                    serde_json::json!({"groupId": "kept", "artifactId": "kept", "props": {}});
                assert_eq!((version.as_deref(), metadata), (Some("3.0"), Some(kept)));
                continue;
            }
            let coords = crate::formats::maven::MavenHandler::parse_coordinates(&path);
            // Sidecars and an index have no coordinates of their own; other
            // formats and a path past the index size stay as they are.
            let skipped = matches!(id, 6 | 8 | 10) || repo == 3;
            let Some(coords) = coords.ok().filter(|_| !skipped) else {
                assert_eq!((version.as_deref(), metadata), (Some("x"), None), "{path}");
                continue;
            };
            let mut expected = serde_json::json!({"groupId": coords.group_id,
                "artifactId": coords.artifact_id, "version": coords.version,
                "extension": coords.extension, "props": {}});
            if let Some(classifier) = coords.classifier {
                expected["classifier"] = classifier.into();
            }
            if id == 5 {
                expected["note"] = 1.into();
                expected["props"] = serde_json::json!({"k": "v"});
            }
            assert_eq!(version.as_ref(), Some(&coords.version), "{path}");
            assert_eq!(metadata, Some(expected), "{path}");
            repaired.push(id);
        }
        assert_eq!(repaired, [1, 2, 3, 5, 11, 13, 16, 17, 18]);
    }

    async fn deploy(fx: &tdh::Fixture, version: &str) {
        let dir = format!("{GROUP}/lib/{version}");
        put(fx, &format!("{dir}/lib-{version}.pom"), pom(version)).await;
        put(
            fx,
            &format!("{dir}/lib-{version}.jar"),
            Bytes::from(format!("jar {version}")),
        )
        .await;
    }

    async fn deploy_build(fx: &tdh::Fixture, build: &str) {
        put(
            fx,
            &format!("{SNAP_DIR}/{build}.pom"),
            pom("1.0.0-SNAPSHOT"),
        )
        .await;
        put(
            fx,
            &format!("{SNAP_DIR}/{build}.jar"),
            Bytes::from(format!("jar {build}")),
        )
        .await;
    }

    async fn get(app: axum::Router, uri: String) -> (StatusCode, String) {
        let (status, body) = tdh::send(app, tdh::get(uri)).await;
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn get_index(fx: &tdh::Fixture) -> (StatusCode, String) {
        let uri = format!("/{}/{GROUP}/lib/maven-metadata.xml", fx.repo_key);
        get(fx.router_with_auth(super::router()), uri).await
    }

    fn listed(xml: &str) -> Vec<String> {
        crate::formats::maven::parse_metadata_versions(xml)
            .map(|(_, _, versions)| versions)
            .unwrap_or_default()
    }

    async fn delete_version(fx: &tdh::Fixture, version: &str) {
        let admin = tdh::admin_auth(fx.user_id, &fx.username);
        for file in [format!("lib-{version}.pom"), format!("lib-{version}.jar")] {
            let deleted = delete_artifact(
                State(fx.state.clone()),
                Extension(Some(admin.clone())),
                Path((fx.repo_key.clone(), format!("{GROUP}/lib/{version}/{file}"))),
                Query(DeleteArtifactQuery::default()),
                HeaderMap::new(),
            )
            .await;
            assert!(deleted.is_ok(), "delete {file}");
        }
    }

    /// What a delete leaves when its best-effort clear of the stored index
    /// failed: the rows are gone, the caches dropped, the stored copy kept.
    async fn delete_with_failed_clear(fx: &tdh::Fixture, path_prefix: &str) {
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true WHERE repository_id = $1 AND path LIKE $2",
        )
        .bind(fx.repo_id)
        .bind(format!("{path_prefix}%"))
        .execute(&fx.pool)
        .await
        .expect("soft-delete the rows");
        invalidate_maven_caches_after_delete(
            &fx.pool,
            fx.repo_id,
            &[("com.example.race6974".to_string(), "lib".to_string())],
        )
        .await;
    }

    /// MD1: the 3.0.0 deploy read the index before 2.0.0 was deleted and
    /// uploads it back with 2.0.0 still in it.
    #[tokio::test]
    async fn deploy_overlapping_a_delete_does_not_list_the_deleted_version() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let index_path = format!("{GROUP}/lib/maven-metadata.xml");
        deploy(&fx, "1.0.0").await;
        deploy(&fx, "2.0.0").await;
        put(&fx, &index_path, client_index(&["1.0.0".into()], "2.0.0")).await;

        let read = listed(&get_index(&fx).await.1);
        delete_version(&fx, "2.0.0").await;
        deploy(&fx, "3.0.0").await;
        put(&fx, &index_path, client_index(&read, "3.0.0")).await;

        let (status, xml) = get_index(&fx).await;
        fx.teardown().await;

        assert_eq!(read, ["1.0.0", "2.0.0"], "the client's read");
        assert_eq!(status, StatusCode::OK, "{xml}");
        assert_eq!(listed(&xml), ["1.0.0", "3.0.0"], "{xml}");
        assert!(xml.contains("<latest>3.0.0</latest>"), "{xml}");
    }

    /// MD2: two deploys read the same index and each uploads it with only
    /// its own version added.
    #[tokio::test]
    async fn parallel_deploys_keep_every_version_listed() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let index_path = format!("{GROUP}/lib/maven-metadata.xml");
        deploy(&fx, "1.0.0").await;
        put(&fx, &index_path, client_index(&[], "1.0.0")).await;

        let read_a = listed(&get_index(&fx).await.1);
        let read_b = listed(&get_index(&fx).await.1);
        deploy(&fx, "2.0.0").await;
        put(&fx, &index_path, client_index(&read_a, "2.0.0")).await;
        deploy(&fx, "3.0.0").await;
        put(&fx, &index_path, client_index(&read_b, "3.0.0")).await;

        let (status, xml) = get_index(&fx).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{xml}");
        assert_eq!(listed(&xml), ["1.0.0", "2.0.0", "3.0.0"], "{xml}");
        assert!(xml.contains("<latest>3.0.0</latest>"), "{xml}");
    }

    /// MD3: the clear of the stored index failed, its versions stay deleted,
    /// down to the last one.
    #[tokio::test]
    async fn failed_clear_does_not_bring_back_deleted_versions() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let index_path = format!("{GROUP}/lib/maven-metadata.xml");
        deploy(&fx, "1.0.0").await;
        deploy(&fx, "2.0.0").await;
        put(&fx, &index_path, client_index(&["1.0.0".into()], "2.0.0")).await;

        delete_with_failed_clear(&fx, &format!("{GROUP}/lib/2.0.0/")).await;
        let (status, xml) = get_index(&fx).await;
        delete_with_failed_clear(&fx, &format!("{GROUP}/lib/1.0.0/")).await;
        let (emptied, emptied_xml) = get_index(&fx).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{xml}");
        assert_eq!(listed(&xml), ["1.0.0"], "{xml}");
        assert!(xml.contains("<release>1.0.0</release>"), "{xml}");
        assert_eq!(emptied, StatusCode::NOT_FOUND, "{emptied_xml}");
    }

    /// The SNAPSHOT version index has the same shape: the build 1 deploy
    /// uploads its index after build 2's, then build 2 goes with a failed
    /// clear of the index naming it.
    #[tokio::test]
    async fn snapshot_index_names_the_newest_stored_build() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let index_path = format!("{SNAP_DIR}/maven-metadata.xml");
        let uri = format!("/{}/{index_path}", fx.repo_key);
        deploy_build(&fx, BUILD_1).await;
        deploy_build(&fx, BUILD_2).await;
        put(
            &fx,
            &index_path,
            client_snapshot_index("20261202.100000", 2),
        )
        .await;
        put(
            &fx,
            &index_path,
            client_snapshot_index("20261201.100000", 1),
        )
        .await;
        let (status, late_write) = get(fx.router_with_auth(super::router()), uri.clone()).await;

        put(
            &fx,
            &index_path,
            client_snapshot_index("20261202.100000", 2),
        )
        .await;
        delete_with_failed_clear(&fx, &format!("{SNAP_DIR}/{BUILD_2}")).await;
        let (after_status, after_delete) =
            get(fx.router_with_auth(super::router()), uri.clone()).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{late_write}");
        assert!(
            late_write.contains("<timestamp>20261202.100000</timestamp>")
                && late_write.contains("<buildNumber>2</buildNumber>"),
            "the newest build must be named: {late_write}"
        );
        assert_eq!(after_status, StatusCode::OK, "{after_delete}");
        assert!(
            after_delete.contains("<buildNumber>1</buildNumber>")
                && !after_delete.contains("20261202.100000"),
            "the deleted build must not be named: {after_delete}"
        );
    }

    /// Every replica serves the index built from the rows, so a deploy tells
    /// the other replicas to drop theirs, as a delete does (#6606).
    #[tokio::test]
    async fn deploy_tells_the_other_replicas_to_drop_their_index() {
        use crate::services::cache_invalidation::{
            parse_invalidation_payload, InvalidationEvent, FORMAT_INDEX_INVALIDATION_CHANNEL,
        };
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let mut listener = sqlx::postgres::PgListener::connect_with(&fx.pool)
            .await
            .expect("listener");
        listener
            .listen(FORMAT_INDEX_INVALIDATION_CHANNEL)
            .await
            .expect("listen");
        deploy(&fx, "1.0.0").await;
        let repo_id = fx.repo_id;
        let published = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let n = listener.recv().await.expect("notification");
                if let Ok(InvalidationEvent::MavenMetadataInvalidated {
                    repo_id: r, gas, ..
                }) = parse_invalidation_payload(n.payload())
                {
                    if r == repo_id {
                        return gas;
                    }
                }
            }
        })
        .await;
        fx.teardown().await;

        let gas = published.expect("no invalidation reached the other replicas");
        assert_eq!(
            gas,
            [("com.example.race6974".to_string(), "lib".to_string())]
        );
    }

    /// A Virtual's SNAPSHOT merge reads a Local member from its rows too.
    #[tokio::test]
    async fn virtual_snapshot_merge_does_not_name_a_deleted_member_build() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let (virtual_id, virtual_key, virtual_dir) =
            tdh::create_repo(&fx.pool, "virtual", "maven").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("add the member");
        let index_path = format!("{SNAP_DIR}/maven-metadata.xml");
        deploy_build(&fx, BUILD_1).await;
        deploy_build(&fx, BUILD_2).await;
        put(
            &fx,
            &index_path,
            client_snapshot_index("20261202.100000", 2),
        )
        .await;
        delete_with_failed_clear(&fx, &format!("{SNAP_DIR}/{BUILD_2}")).await;

        let admin = tdh::router_with_auth(
            super::router(),
            fx.state.clone(),
            tdh::admin_auth(fx.user_id, &fx.username),
        );
        let (status, xml) = get(admin, format!("/{virtual_key}/{index_path}")).await;
        tdh::cleanup_member_repo(&fx.pool, fx.repo_id, &virtual_dir).await;
        tdh::cleanup_member_repo(&fx.pool, virtual_id, &virtual_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{xml}");
        assert!(
            xml.contains("<buildNumber>1</buildNumber>") && !xml.contains("20261202.100000"),
            "the deleted build must not be named: {xml}"
        );
    }
}
