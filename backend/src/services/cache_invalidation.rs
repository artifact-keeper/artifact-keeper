//! Cross-replica cache-invalidation fanout over Postgres `LISTEN`/`NOTIFY`.
//!
//! Several authorization-sensitive caches are process-local:
//!
//! - the API-token validation cache (`auth_service`, 5-minute TTL),
//! - the repository-metadata cache (`api::RepoCache`, 60-second TTL),
//! - the fine-grained permission cache (`permission_service`, 30-second TTL).
//!
//! In multi-replica deployments a security-relevant write handled by replica A
//! (token revocation, user deactivation, repo public→private flip, permission
//! or group-membership change) is invisible to replicas B..N until their local
//! TTL expires, leaving a 30–300 s stale-authorization window.
//!
//! This module closes that window: database triggers (migration 142) call
//! `pg_notify` on the [`CACHE_INVALIDATION_CHANNEL`] whenever one of those
//! writes commits, and every backend process runs a listener task that maps
//! each received [`InvalidationEvent`] onto the existing process-local
//! invalidation helpers.
//!
//! The same channel also carries the npm computed-packument invalidation
//! (#2490). Unlike the trigger-emitted kinds above, that event is published
//! application-side ([`notify_npm_packument_invalidated`]) by the replica
//! that handled a local npm write (publish, dist-tag change, artifact
//! delete): only the application knows the affected package name and the set
//! of virtual repositories whose computed packument changed with it, and the
//! emit happens after the write's local invalidation, so a receiving replica
//! always recomputes from committed state.
//!
//! Postgres notifications are delivered only to sessions that are currently
//! listening, so this is a best-effort latency optimisation layered on top of
//! the existing TTLs, not a consistency proof: on listener startup and on
//! every reconnect the affected caches are conservatively flushed because
//! notifications may have been missed while not listening. Every invalidation
//! and flush also moves a counter that a cache fill notes before it reads the
//! database, so a value read before a change is not stored after the
//! invalidation of that change (GHSA-q435-hgxc-x6x3). If a replica stays
//! disconnected, the TTL remains the final safety bound.

use std::sync::Arc;
use std::time::Duration;

use metrics::counter;
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgListener;
use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::services::app_state::{
    flush_repo_caches, invalidate_repo_key, RepoCache, RepoMissCache,
};
use crate::services::auth_service;
use crate::services::npm_packument_cache::NpmPackumentCache;
use crate::services::permission_service::PermissionService;

/// Upper bound for the reconnect backoff. Long enough to avoid hammering a
/// database that is down, short enough that a recovered database is picked
/// up quickly (until then the TTLs bound staleness).
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(30);

/// Postgres notification channel the triggers publish on and the listener
/// subscribes to. Versioned so a future incompatible payload schema can move
/// to a `_v2` channel without confusing old replicas during a rolling deploy.
pub const CACHE_INVALIDATION_CHANNEL: &str = "ak_cache_invalidation_v1";

/// Channel of [`InvalidationEvent::CondaRepodataInvalidated`] (#4174), same
/// envelope, same listener. Kept off [`CACHE_INVALIDATION_CHANNEL`] because a
/// replica that does not know an event answers it with
/// [`conservative_flush_all`]: during a rolling upgrade every conda rebuild
/// (each upload and each backfill batch) would make every 1.11.x replica
/// drop its authorization caches and re-run bcrypt per API token. Older
/// replicas do not listen here. Missing the event costs nothing but memory,
/// since every conda read checks the subdir revision.
pub const CONDA_REPODATA_INVALIDATION_CHANNEL: &str = "ak_conda_repodata_invalidation_v1";

/// Channel of [`InvalidationEvent::AgeGateDecisionChanged`] (#6345), same
/// envelope, same listener. Off [`CACHE_INVALIDATION_CHANNEL`] for the reason
/// given on [`CONDA_REPODATA_INVALIDATION_CHANNEL`]: an older replica that
/// does not know the kind would flush its authorization caches on every
/// review decision during a rolling upgrade. Older replicas do not listen
/// here and keep converging by their memo TTLs.
pub const AGE_GATE_INVALIDATION_CHANNEL: &str = "ak_age_gate_invalidation_v1";

/// Channel of [`InvalidationEvent::CargoIndexInvalidated`] and
/// [`InvalidationEvent::MavenMetadataInvalidated`] (#6606), same envelope,
/// same listener. Off [`CACHE_INVALIDATION_CHANNEL`] for the reason given on
/// [`CONDA_REPODATA_INVALIDATION_CHANNEL`]: an older replica that does not
/// know these kinds would flush its authorization caches on every Cargo or
/// Maven delete during a rolling upgrade. Older replicas do not listen here
/// and keep converging by their cache TTLs (300 s Cargo, 60 s Maven).
///
/// The same holds for every later kind: a new [`InvalidationEvent`] variant
/// needs a channel of its own (with its `_v1` suffix, added to
/// `connect_and_flush`), never an existing one. A replica on the previous
/// release cannot parse the new kind and answers it with
/// [`conservative_flush_all`], which flushes its authorization caches and
/// re-runs bcrypt for every cached API token, on each event.
pub const FORMAT_INDEX_INVALIDATION_CHANNEL: &str = "ak_format_index_invalidation_v1";

/// Channel of [`InvalidationEvent::QuarantineConfigChanged`], same envelope,
/// same listener. A channel of its own for the reason given on
/// [`FORMAT_INDEX_INVALIDATION_CHANNEL`]. Older replicas do not listen here
/// and keep converging by the settings cache TTL (30 s).
pub const QUARANTINE_CONFIG_INVALIDATION_CHANNEL: &str = "ak_quarantine_config_invalidation_v1";

/// Payload schema version expected inside each notification envelope.
pub const CACHE_INVALIDATION_VERSION: u8 = 1;

/// A single cache-invalidation event, JSON-encoded by the migration-142
/// trigger functions as `{"v":1,"kind":"<snake_case_kind>",...fields}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InvalidationEvent {
    /// `api_tokens.revoked_at` transitioned NULL → non-NULL.
    ApiTokenRevoked { token_id: Uuid },
    /// The user was deactivated (`users.is_active` → false), hard-deleted, or
    /// had `users.is_admin` changed (migration 472); no cached API-token
    /// validation for them may be answered from the cache.
    UserApiTokensInvalidated { user_id: Uuid },
    /// An auth-relevant column of `repositories` changed (`key`, `format`,
    /// `repo_type`, `upstream_url`, `storage_backend`, `storage_path`,
    /// `is_public`). `old_key == new_key` unless the repo was renamed.
    RepositoryChanged { old_key: String, new_key: String },
    /// The repository row was deleted.
    RepositoryDeleted { key: String },
    /// Permission CRUD, group-membership change, or group delete. Coarse by
    /// design: the whole permission cache is flushed (30 s TTL, so the
    /// refill burst is bounded); fine-grained keys can come later if needed.
    PermissionsChanged,
    /// A local npm write (publish, dist-tag change, artifact delete) changed
    /// the computed packument for `package` (#2490). `repo_keys` lists the
    /// hosting repository and every virtual repository containing it; each
    /// replica drops all of its cached packument variants (full/corgi ×
    /// gzip/identity × base URL) for those repositories, so a publish handled
    /// by one replica is immediately visible through every replica instead of
    /// only converging per-variant via stale-while-revalidate reads.
    ///
    /// The scopes are repository ids, the packument cache's key since
    /// GHSA-r6vp-hhh9-xm97 (a repository key can be reused by another
    /// repository). The field keeps its wire name so a replica on the previous
    /// release still parses the event during a rolling upgrade; it matches
    /// none of its key-scoped entries, which then age out by their TTL.
    ///
    /// Emitted application-side by [`notify_npm_packument_invalidated`], not
    /// by a migration-142 trigger.
    NpmPackumentInvalidated {
        repo_keys: Vec<String>,
        package: String,
    },
    /// A Remote repository's upstream filter was saved or removed (#4399).
    /// Each replica drops its compiled copy so the change applies at once
    /// rather than after the filter cache TTL.
    ///
    /// Emitted application-side by [`notify_upstream_filter_changed`].
    UpstreamFilterChanged { repo_id: Uuid },
    /// A hosted conda repository's shards and revisions were rebuilt for
    /// `subdirs` (#4174). Each replica drops its kept repodata documents,
    /// shard indexes and channeldata for them. Correctness does not depend
    /// on it: every conda read checks the subdir revision first, so a missed
    /// event only keeps a superseded entry in memory until it is evicted.
    ///
    /// Emitted by the rebuild transaction in `handlers/conda/shard_store.rs`
    /// on [`CONDA_REPODATA_INVALIDATION_CHANNEL`], not on the shared one.
    CondaRepodataInvalidated { repo_id: Uuid, subdirs: Vec<String> },
    /// An age-gate policy write or review decision (approve, reject, reopen)
    /// for `repo_id` (#6345). Each replica drops its memos of that
    /// repository's gate decisions and the Virtual Maven metadata merges of
    /// `virtual_ids`, the Virtuals that reach `repo_id`; `None` means every
    /// Virtual (the list could not be read, or would not fit in a payload).
    ///
    /// Emitted by `age_gate_service` on [`AGE_GATE_INVALIDATION_CHANNEL`].
    AgeGateDecisionChanged {
        repo_id: Uuid,
        virtual_ids: Option<Vec<Uuid>>,
    },
    /// A crate's version set changed (publish or delete) in `repo_keys[0]`
    /// (#6606). `repo_keys` lists that repository and every Virtual serving
    /// it; each replica drops its cached sparse-index files of `crates`
    /// (lowercased names) under those scopes.
    ///
    /// The scopes are repository ids, the index cache's key since
    /// GHSA-r6vp-hhh9-xm97 (a repository key can be reused by another
    /// repository). The field keeps its wire name so a replica on the previous
    /// release still parses the event during a rolling upgrade; it matches
    /// none of its key-scoped entries, which then age out by their TTL.
    ///
    /// Emitted by `cargo::invalidate_crate_index_caches` on
    /// [`FORMAT_INDEX_INVALIDATION_CHANNEL`].
    CargoIndexInvalidated {
        repo_keys: Vec<String>,
        crates: Vec<String>,
    },
    /// Versions of the `gas` (group, artifact) of `repo_id` were deleted
    /// (#6606). Each replica drops its generated `maven-metadata.xml` of each
    /// GA, the repository's prefixes file, and the Virtual GA merges of
    /// `virtual_ids` (`None`: every Virtual).
    ///
    /// Emitted by `maven::invalidate_maven_caches_after_delete` on
    /// [`FORMAT_INDEX_INVALIDATION_CHANNEL`].
    MavenMetadataInvalidated {
        repo_id: Uuid,
        gas: Vec<(String, String)>,
        virtual_ids: Option<Vec<Uuid>>,
    },
    /// The quarantine settings of `repo_id` in `repository_config` were
    /// written or removed. Each replica drops its cached copy, so an upload
    /// is held or let through by the new settings at once.
    ///
    /// Emitted by the migration 504 triggers on
    /// [`QUARANTINE_CONFIG_INVALIDATION_CHANNEL`].
    QuarantineConfigChanged { repo_id: Uuid },
}

/// Versioned wrapper matching the exact JSON the triggers emit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidationEnvelope {
    pub v: u8,
    #[serde(flatten)]
    pub event: InvalidationEvent,
}

/// Handles to the per-process caches the listener evicts from. The API-token
/// caches are process-global statics in `auth_service` and need no handle.
#[derive(Clone)]
pub struct CacheInvalidationHandles {
    pub repo_cache: RepoCache,
    /// Negative half of the repository cache (#3750). Evicted together with
    /// `repo_cache` so a key another replica has just created or renamed into
    /// stops being answered from this replica's "no such repository"
    /// tombstone.
    pub repo_miss_cache: RepoMissCache,
    pub permission_service: Arc<PermissionService>,
    /// npm computed-packument cache (#2490). `None` when the cache is
    /// disabled; the event is then a no-op on this replica.
    pub npm_packument_cache: Option<Arc<NpmPackumentCache>>,
    /// Cargo sparse-index cache (#6606). `None` makes the Cargo event a
    /// no-op on this replica.
    pub cargo_index_cache: Option<crate::services::app_state::IndexCache>,
}

/// Parse one notification payload into an [`InvalidationEvent`].
///
/// Returns `Err` for malformed JSON, an unknown `kind`, or a version other
/// than [`CACHE_INVALIDATION_VERSION`]; the caller must treat any `Err` as a
/// signal to conservatively flush all affected caches rather than silently
/// ignoring a payload it cannot understand.
pub fn parse_invalidation_payload(payload: &str) -> Result<InvalidationEvent, String> {
    let envelope: InvalidationEnvelope =
        serde_json::from_str(payload).map_err(|e| format!("malformed payload: {e}"))?;
    if envelope.v != CACHE_INVALIDATION_VERSION {
        return Err(format!(
            "unsupported payload version {} (expected {})",
            envelope.v, CACHE_INVALIDATION_VERSION
        ));
    }
    Ok(envelope.event)
}

/// Apply one event to this process's caches, idempotently. Each arm reuses
/// the same invalidation helper the originating replica calls locally, so
/// same-replica and cross-replica behavior cannot drift apart.
pub async fn apply_invalidation_event(
    handles: &CacheInvalidationHandles,
    event: &InvalidationEvent,
) {
    match event {
        InvalidationEvent::ApiTokenRevoked { token_id } => {
            auth_service::mark_api_token_revoked(*token_id);
            // JWTs exchanged from the token carry its id as their root
            // family (GHSA-r977-7gg9-r3gc): refuse them here at once too.
            auth_service::mark_session_family_revoked(*token_id);
        }
        InvalidationEvent::UserApiTokensInvalidated { user_id } => {
            auth_service::invalidate_user_token_cache_entries(*user_id);
        }
        InvalidationEvent::RepositoryChanged { old_key, new_key } => {
            invalidate_repo_key(&handles.repo_cache, &handles.repo_miss_cache, old_key).await;
            invalidate_repo_key(&handles.repo_cache, &handles.repo_miss_cache, new_key).await;
            // The proxy's key lookup and sidecar memo, so a rename or a
            // create elsewhere is not answered from them here.
            crate::services::proxy_service::forget_repository_keys(&[old_key, new_key]).await;
        }
        InvalidationEvent::RepositoryDeleted { key } => {
            invalidate_repo_key(&handles.repo_cache, &handles.repo_miss_cache, key).await;
            crate::services::proxy_service::forget_repository_keys(&[key]).await;
        }
        InvalidationEvent::PermissionsChanged => {
            handles.permission_service.invalidate_cache();
        }
        InvalidationEvent::NpmPackumentInvalidated { repo_keys, package } => {
            if let Some(cache) = handles.npm_packument_cache.as_ref() {
                // Repository ids since GHSA-r6vp-hhh9-xm97. A scope that is not
                // an id was sent by a replica on the previous release and names
                // a key-scoped entry this replica never writes: nothing to drop.
                for repo_id in repo_keys.iter().filter_map(|s| s.parse::<Uuid>().ok()) {
                    cache.invalidate_package(repo_id, package).await;
                }
            }
        }
        InvalidationEvent::UpstreamFilterChanged { repo_id } => {
            crate::services::upstream_filter::invalidate_cached_filter(*repo_id).await;
        }
        InvalidationEvent::CondaRepodataInvalidated { repo_id, subdirs } => {
            crate::services::conda_repodata_cache::invalidate_local(*repo_id, subdirs).await;
        }
        InvalidationEvent::AgeGateDecisionChanged {
            repo_id,
            virtual_ids,
        } => {
            crate::services::age_gate_service::forget_decision_memos(
                Some(*repo_id),
                virtual_ids.as_deref(),
            );
        }
        InvalidationEvent::CargoIndexInvalidated { repo_keys, crates } => {
            if let Some(cache) = handles.cargo_index_cache.as_ref() {
                crate::services::cargo_index_cache::remove_crate_index_entries(
                    cache, repo_keys, crates,
                )
                .await;
            }
        }
        InvalidationEvent::MavenMetadataInvalidated {
            repo_id,
            gas,
            virtual_ids,
        } => {
            crate::services::maven_metadata_cache::forget_maven_caches_after_delete(
                *repo_id,
                gas,
                virtual_ids.as_deref(),
            )
            .await;
        }
        InvalidationEvent::QuarantineConfigChanged { repo_id } => {
            crate::services::quarantine_service::invalidate_config_cache(*repo_id);
        }
    }
}

/// Drop the Maven caches a delete of `gas` from `repo_id` made stale, on this
/// replica and on every other one (#6606). The generation and Virtual merge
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
    crate::services::maven_metadata_cache::forget_maven_caches_after_delete(
        repo_id,
        gas,
        virtual_ids.as_deref(),
    )
    .await;
    notify_maven_metadata_invalidated(db, repo_id, gas, virtual_ids).await;
}

/// Drop the cached sparse-index entries of `crates` (lowercased names) in
/// the repository `repo_id` and in every virtual repository that includes
/// it, recursively (#3840). Run whenever a crate's version set
/// changes: on publish, and on every delete path, the REST delete and the
/// lifecycle sweep (#6469), which otherwise left the index listing a removed
/// version for up to `INDEX_CACHE_TTL_SECS`. The ancestors are looked up
/// once for all crates, and the cache lock is taken once. The other replicas
/// drop the same entries through the cache-invalidation listener (#6606).
pub(crate) async fn invalidate_crate_index_caches(
    db: &sqlx::PgPool,
    cache: &crate::services::app_state::IndexCache,
    repo_id: uuid::Uuid,
    crates: &[String],
) {
    if crates.is_empty() {
        return;
    }
    // Entries are keyed by repository id (`index_cache_key`), so the scopes
    // named here, locally and to the other replicas, are ids too.
    let mut repo_scopes = vec![repo_id.to_string()];
    repo_scopes.extend(
        crate::services::repository_service::RepositoryService::new(db.clone())
            .virtual_ancestor_ids(repo_id)
            .await
            .into_iter()
            .map(|id| id.to_string()),
    );
    let crates: Vec<String> = crates.iter().map(|name| name.to_lowercase()).collect();
    crate::services::cargo_index_cache::remove_crate_index_entries(cache, &repo_scopes, &crates)
        .await;
    // The index cache is per process: tell the other replicas too (#6606),
    // after the local drop, as npm does for its packuments (#2490).
    notify_cargo_index_invalidated(db, &repo_scopes, &crates).await;
}

/// Conservatively flush every cache family this module manages. Used on
/// listener startup, on reconnect, and on any payload that fails to parse.
///
/// The npm computed-packument cache is deliberately NOT flushed here: a
/// missed [`InvalidationEvent::NpmPackumentInvalidated`] is a bounded,
/// non-authorization staleness (the entry ages out of its fresh window and
/// stale-while-revalidate converges it — the pre-#2490 behavior), whereas
/// flushing every cached packument on each listener reconnect would trade a
/// database blip for a cold-cache burst of upstream registry refetches.
pub async fn conservative_flush_all(handles: &CacheInvalidationHandles) {
    let flushed_token_entries = auth_service::flush_all_api_token_cache_entries();
    flush_repo_caches(&handles.repo_cache, &handles.repo_miss_cache).await;
    handles.permission_service.invalidate_cache();
    // Quarantine settings changes may have been missed: an upload accepted on
    // the old ones is never held.
    crate::services::quarantine_service::flush_config_cache();
    // Repository renames, creates and deletes may have been missed too.
    crate::services::proxy_service::forget_all_repository_keys().await;
    // Age-gate decisions (#6345) may have been missed too: a rejected
    // version must not stay listed for the memo windows.
    crate::services::age_gate_service::forget_decision_memos(None, None);
    counter!("ak_cache_invalidation_conservative_flushes_total").increment(1);
    tracing::info!(
        flushed_token_entries,
        "conservatively flushed authorization caches (listener start/reconnect or bad payload)"
    );
}

/// Handle one raw notification payload: apply it if it parses, otherwise
/// log and conservatively flush. Failing closed on unparseable payloads
/// means a newer schema (or a corrupted payload) degrades to an extra cache
/// refill instead of a silently retained stale authorization.
pub async fn handle_notification_payload(handles: &CacheInvalidationHandles, payload: &str) {
    match parse_invalidation_payload(payload) {
        Ok(event) => {
            counter!("ak_cache_invalidation_events_total").increment(1);
            tracing::debug!(?event, "applying cache-invalidation event");
            apply_invalidation_event(handles, &event).await;
        }
        Err(reason) => {
            counter!("ak_cache_invalidation_parse_errors_total").increment(1);
            tracing::warn!(
                %reason,
                "unparseable cache-invalidation payload; conservatively flushing caches"
            );
            conservative_flush_all(handles).await;
        }
    }
}

/// Soft bound on one NOTIFY payload. Postgres rejects payloads over 8000
/// bytes; chunking well under that keeps a package contained in many virtual
/// repositories from ever producing an undeliverable notification.
const NOTIFY_PAYLOAD_SOFT_MAX_BYTES: usize = 6000;

/// Serialize the [`InvalidationEvent::RepositoryChanged`] envelope a
/// repository *creation* publishes (#3750).
///
/// Migration 142 puts `ak_repository_changed_notify` on `AFTER UPDATE` and
/// `ak_repository_deleted_notify` on `AFTER DELETE`, but there is no INSERT
/// trigger — a create emits nothing, because until the negative cache existed
/// no replica could hold anything about a key that had never resolved. It can
/// now: a replica that probed the key while it was free holds a "no such
/// repository" tombstone for up to `REPO_CACHE_TTL_SECS`, and without an event
/// the newly created repository stays invisible there for the rest of it.
///
/// The payload is byte-compatible with what the UPDATE trigger emits for a
/// non-rename change (`old_key == new_key`, which the trigger produces
/// whenever an auth-relevant column other than `key` changed), so the
/// receiving side needs no new arm, no new kind, and no version bump: it takes
/// the existing [`InvalidationEvent::RepositoryChanged`] path and evicts both
/// repository caches for the key. Pure, so the shape is unit-testable without
/// a database; by construction it round-trips through
/// [`parse_invalidation_payload`].
pub fn repository_created_invalidation_payload(key: &str) -> String {
    serde_json::to_string(&InvalidationEnvelope {
        v: CACHE_INVALIDATION_VERSION,
        event: InvalidationEvent::RepositoryChanged {
            old_key: key.to_string(),
            new_key: key.to_string(),
        },
    })
    .expect("repository-created invalidation envelope must serialize")
}

/// Publish [`repository_created_invalidation_payload`] for `key` on
/// [`CACHE_INVALIDATION_CHANNEL`], so every listening replica drops any
/// negative-cache tombstone it holds for a repository that now exists (#3750).
///
/// Best-effort, matching the module's posture and the npm emitter below: the
/// caller has already invalidated locally and the row is already committed, so
/// on failure the only consequence is that other replicas converge by TTL
/// instead of immediately — the behavior before this emitter existed. Errors
/// are counted and logged, never propagated into the create response.
pub async fn notify_repository_created(pool: &PgPool, key: &str) {
    let payload = repository_created_invalidation_payload(key);
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CACHE_INVALIDATION_CHANNEL)
        .bind(&payload)
        .execute(pool)
        .await
    {
        counter!("ak_cache_invalidation_notify_errors_total").increment(1);
        tracing::warn!(
            error = %e,
            repo_key = key,
            "failed to publish repository-created invalidation; \
             other replicas drop their negative-cache entry by TTL"
        );
    }
}

/// Serialize one [`InvalidationEvent::NpmPackumentInvalidated`] envelope for
/// `repo_keys`/`package`, chunking `repo_keys` so every payload stays under
/// [`NOTIFY_PAYLOAD_SOFT_MAX_BYTES`]. Pure so the chunking contract is unit
/// testable; by construction each payload round-trips through
/// [`parse_invalidation_payload`].
pub fn npm_packument_invalidation_payloads(repo_keys: &[String], package: &str) -> Vec<String> {
    // A single repo key (<= 255 chars) plus a package name (<= 214) always
    // fits on its own, so every chunk stays under the bound.
    chunked_payloads(repo_keys, |keys| {
        InvalidationEvent::NpmPackumentInvalidated {
            repo_keys: keys,
            package: package.to_string(),
        }
    })
}

/// Publish an [`InvalidationEvent::NpmPackumentInvalidated`] for
/// `repo_keys`/`package` on [`CACHE_INVALIDATION_CHANNEL`], so every
/// listening replica drops its process-local computed-packument entries
/// (#2490). Best-effort by design, matching the module's posture: on failure
/// the local invalidation the caller already performed stands, and other
/// replicas converge through stale-while-revalidate within their TTL bounds
/// (the pre-#2490 behavior).
pub async fn notify_npm_packument_invalidated(pool: &PgPool, repo_keys: &[String], package: &str) {
    for payload in npm_packument_invalidation_payloads(repo_keys, package) {
        if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CACHE_INVALIDATION_CHANNEL)
            .bind(&payload)
            .execute(pool)
            .await
        {
            counter!("ak_cache_invalidation_notify_errors_total").increment(1);
            tracing::warn!(
                error = %e,
                package,
                "failed to publish npm packument invalidation; \
                 other replicas converge via stale-while-revalidate"
            );
        }
    }
}

/// Serialize `event_for(chunk)` envelopes over `items`, splitting `items` so
/// every payload stays under [`NOTIFY_PAYLOAD_SOFT_MAX_BYTES`]. A single item
/// that does not fit on its own is still sent alone (Postgres takes up to
/// 8000 bytes). Shared by the #6606 events.
fn chunked_payloads<T: Clone>(
    items: &[T],
    event_for: impl Fn(Vec<T>) -> InvalidationEvent,
) -> Vec<String> {
    chunks_that_fit(items, &event_for)
        .into_iter()
        .map(|chunk| serialize_event(event_for(chunk)))
        .collect()
}

fn serialize_event(event: InvalidationEvent) -> String {
    serde_json::to_string(&InvalidationEnvelope {
        v: CACHE_INVALIDATION_VERSION,
        event,
    })
    .expect("invalidation envelope must serialize")
}

/// Split `items` into consecutive chunks whose `event_for(chunk)` payload
/// fits under [`NOTIFY_PAYLOAD_SOFT_MAX_BYTES`]; a single item that does not
/// fit on its own is a chunk alone.
fn chunks_that_fit<T: Clone>(
    items: &[T],
    event_for: &impl Fn(Vec<T>) -> InvalidationEvent,
) -> Vec<Vec<T>> {
    let fits = |chunk: &[T]| {
        serialize_event(event_for(chunk.to_vec())).len() <= NOTIFY_PAYLOAD_SOFT_MAX_BYTES
    };
    let mut chunks = Vec::new();
    let mut chunk: Vec<T> = Vec::new();
    for item in items {
        chunk.push(item.clone());
        if chunk.len() > 1 && !fits(&chunk) {
            let overflow = chunk.pop().expect("chunk has at least two entries");
            chunks.push(std::mem::replace(&mut chunk, vec![overflow]));
        }
    }
    if !chunk.is_empty() {
        chunks.push(chunk);
    }
    chunks
}

/// Payloads of [`InvalidationEvent::CargoIndexInvalidated`] for `crates`
/// under `repo_keys` (#6606). Both lists are chunked: the keys into groups
/// that fit next to the longest crate name (a repository inside many
/// Virtuals with long keys would not fit in one payload otherwise), then the
/// crates within each group. Every (key, crate) pair is sent exactly once.
///
/// `repo_keys` is never empty in practice (it starts with the repository's
/// own key); an empty list yields no payload, so nothing would be sent.
pub fn cargo_index_invalidation_payloads(repo_keys: &[String], crates: &[String]) -> Vec<String> {
    debug_assert!(
        !repo_keys.is_empty(),
        "a Cargo index invalidation names at least the repository itself"
    );
    let longest = crates
        .iter()
        .max_by_key(|name| name.len())
        .cloned()
        .unwrap_or_default();
    let key_groups = chunks_that_fit(repo_keys, &|keys| {
        InvalidationEvent::CargoIndexInvalidated {
            repo_keys: keys,
            crates: vec![longest.clone()],
        }
    });
    key_groups
        .into_iter()
        .flat_map(|keys| {
            chunked_payloads(crates, |crates| InvalidationEvent::CargoIndexInvalidated {
                repo_keys: keys.clone(),
                crates,
            })
        })
        .collect()
}

/// Payloads of [`InvalidationEvent::MavenMetadataInvalidated`] for `gas` of
/// `repo_id`, the GA list chunked to fit (#6606). A Virtual list that would
/// not fit next to one GA is sent as `None` ("every Virtual").
pub fn maven_metadata_invalidation_payloads(
    repo_id: Uuid,
    gas: &[(String, String)],
    virtual_ids: Option<Vec<Uuid>>,
) -> Vec<String> {
    let fits = |virtual_ids: &Option<Vec<Uuid>>| {
        gas.first().is_none_or(|first| {
            serde_json::to_string(&InvalidationEnvelope {
                v: CACHE_INVALIDATION_VERSION,
                event: InvalidationEvent::MavenMetadataInvalidated {
                    repo_id,
                    gas: vec![first.clone()],
                    virtual_ids: virtual_ids.clone(),
                },
            })
            .map(|p| p.len() <= NOTIFY_PAYLOAD_SOFT_MAX_BYTES)
            .unwrap_or(false)
        })
    };
    let virtual_ids = if fits(&virtual_ids) {
        virtual_ids
    } else {
        None
    };
    chunked_payloads(gas, |gas| InvalidationEvent::MavenMetadataInvalidated {
        repo_id,
        gas,
        virtual_ids: virtual_ids.clone(),
    })
}

/// Send `payloads` on [`FORMAT_INDEX_INVALIDATION_CHANNEL`], best-effort: the
/// caller has already invalidated locally, and the other replicas converge
/// within the cache TTLs if a send fails.
async fn notify_format_index(pool: &PgPool, payloads: Vec<String>, what: &'static str) {
    for payload in payloads {
        if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(FORMAT_INDEX_INVALIDATION_CHANNEL)
            .bind(&payload)
            .execute(pool)
            .await
        {
            counter!("ak_cache_invalidation_notify_errors_total").increment(1);
            tracing::warn!(
                error = %e,
                what,
                "failed to publish a cache invalidation; other replicas converge within the TTL"
            );
        }
    }
}

/// Tell every other replica to drop its sparse-index files of `crates` under
/// `repo_keys` (#6606).
pub async fn notify_cargo_index_invalidated(
    pool: &PgPool,
    repo_keys: &[String],
    crates: &[String],
) {
    notify_format_index(
        pool,
        cargo_index_invalidation_payloads(repo_keys, crates),
        "cargo index",
    )
    .await;
}

/// Tell every other replica to drop its Maven caches for `gas` of `repo_id`
/// and the Virtual merges of `virtual_ids` (#6606).
pub async fn notify_maven_metadata_invalidated(
    pool: &PgPool,
    repo_id: Uuid,
    gas: &[(String, String)],
    virtual_ids: Option<Vec<Uuid>>,
) {
    notify_format_index(
        pool,
        maven_metadata_invalidation_payloads(repo_id, gas, virtual_ids),
        "maven metadata",
    )
    .await;
}

/// Serialize one [`InvalidationEvent::CondaRepodataInvalidated`] envelope.
/// A repository rebuilds a bounded batch of keys per transaction, so the
/// subdir list stays far below the NOTIFY payload limit; a list that would
/// not fit is truncated to an empty one, which the receiver reads as "every
/// subdir of the repository".
pub fn conda_repodata_invalidation_payload(repo_id: Uuid, subdirs: &[String]) -> String {
    let payload = |subdirs: Vec<String>| {
        serde_json::to_string(&InvalidationEnvelope {
            v: CACHE_INVALIDATION_VERSION,
            event: InvalidationEvent::CondaRepodataInvalidated { repo_id, subdirs },
        })
        .expect("conda repodata invalidation envelope must serialize")
    };
    let full = payload(subdirs.to_vec());
    if full.len() <= NOTIFY_PAYLOAD_SOFT_MAX_BYTES {
        full
    } else {
        payload(Vec::new())
    }
}

/// Serialize one [`InvalidationEvent::AgeGateDecisionChanged`] envelope. A
/// list of Virtuals that would not fit under [`NOTIFY_PAYLOAD_SOFT_MAX_BYTES`]
/// is sent as `None`, which the receiver reads as "every Virtual".
pub fn age_gate_decision_changed_payload(repo_id: Uuid, virtual_ids: Option<Vec<Uuid>>) -> String {
    let payload = |virtual_ids: Option<Vec<Uuid>>| {
        serde_json::to_string(&InvalidationEnvelope {
            v: CACHE_INVALIDATION_VERSION,
            event: InvalidationEvent::AgeGateDecisionChanged {
                repo_id,
                virtual_ids,
            },
        })
        .expect("age gate invalidation envelope must serialize")
    };
    let full = payload(virtual_ids);
    if full.len() <= NOTIFY_PAYLOAD_SOFT_MAX_BYTES {
        full
    } else {
        tracing::info!(
            repository_id = %repo_id,
            "age gate invalidation: too many Virtuals for one notification; \
             the other replicas drop every Virtual Maven metadata merge"
        );
        payload(None)
    }
}

/// Publish an [`InvalidationEvent::AgeGateDecisionChanged`] so every listening
/// replica drops its memos of `repo_id`'s gate decisions and the Virtual Maven
/// metadata merges over it (#6345). Best-effort: the caller has already
/// invalidated locally, and on failure other replicas converge within the
/// memo TTLs (60 s for the merges).
pub async fn notify_age_gate_decision_changed(
    pool: &PgPool,
    repo_id: Uuid,
    virtual_ids: Option<Vec<Uuid>>,
) {
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(AGE_GATE_INVALIDATION_CHANNEL)
        .bind(age_gate_decision_changed_payload(repo_id, virtual_ids))
        .execute(pool)
        .await
    {
        counter!("ak_cache_invalidation_notify_errors_total").increment(1);
        tracing::warn!(
            error = %e,
            repository_id = %repo_id,
            "failed to publish age gate invalidation; \
             other replicas converge within the memo TTLs"
        );
    }
}

/// Serialize one [`InvalidationEvent::UpstreamFilterChanged`] envelope.
pub fn upstream_filter_changed_payload(repo_id: Uuid) -> String {
    serde_json::to_string(&InvalidationEnvelope {
        v: CACHE_INVALIDATION_VERSION,
        event: InvalidationEvent::UpstreamFilterChanged { repo_id },
    })
    .expect("upstream filter invalidation envelope must serialize")
}

/// Publish an [`InvalidationEvent::UpstreamFilterChanged`] so every listening
/// replica drops its compiled upstream filter for `repo_id` (#4399).
/// Best-effort: on failure other replicas converge within the filter cache
/// TTL (30 s).
pub async fn notify_upstream_filter_changed(pool: &PgPool, repo_id: Uuid) {
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CACHE_INVALIDATION_CHANNEL)
        .bind(upstream_filter_changed_payload(repo_id))
        .execute(pool)
        .await
    {
        counter!("ak_cache_invalidation_notify_errors_total").increment(1);
        tracing::warn!(
            error = %e,
            repository_id = %repo_id,
            "failed to publish upstream filter invalidation; \
             other replicas converge within the filter cache TTL"
        );
    }
}

/// Connect a dedicated [`sqlx::postgres::PgListener`], `LISTEN` on
/// [`CACHE_INVALIDATION_CHANNEL`], conservatively flush the local caches
/// (notifications may have been missed before this point), then spawn the
/// receive loop and return its handle.
///
/// The receive loop reconnects with bounded exponential backoff and flushes
/// the local caches after every reconnect; the process keeps serving requests
/// (degraded to TTL-bound staleness) while the listener is down. The task
/// exits when `shutdown` is cancelled.
///
/// When the initial connection cannot be established the handle is still
/// returned: the spawned task keeps retrying in the background so a
/// temporarily unreachable database at boot does not abort startup.
pub async fn start_cache_invalidation_listener(
    pool: PgPool,
    handles: CacheInvalidationHandles,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    // Establish the first LISTEN before returning so callers know that any
    // event committed after this function resolves will be observed (or, if
    // the database is unreachable at boot, the task below keeps retrying
    // while the process serves requests under TTL-bound staleness).
    let initial = connect_and_flush(&pool, &handles).await;

    tokio::spawn(async move {
        let mut listener = initial;
        let mut backoff = Duration::from_secs(1);
        loop {
            let mut current = match listener.take() {
                Some(l) => l,
                None => {
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                    match connect_and_flush(&pool, &handles).await {
                        Some(l) => l,
                        None => continue,
                    }
                }
            };
            backoff = Duration::from_secs(1);

            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    received = current.try_recv() => match received {
                        Ok(Some(notification)) => {
                            handle_notification_payload(&handles, notification.payload()).await;
                        }
                        // sqlx re-established the connection under the hood;
                        // LISTEN is active again but anything committed in
                        // the gap was missed.
                        Ok(None) => {
                            counter!("ak_cache_invalidation_reconnects_total").increment(1);
                            tracing::warn!(
                                "cache-invalidation listener reconnected; flushing caches"
                            );
                            conservative_flush_all(&handles).await;
                        }
                        // Reconnect failed inside sqlx: drop this listener and
                        // go back to explicit connect-with-backoff so the
                        // conservative flush runs only once LISTEN is truly
                        // re-established (flushing earlier would let a cache
                        // refill go stale again before we are listening).
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                "cache-invalidation listener lost; reconnecting with backoff"
                            );
                            break;
                        }
                    }
                }
            }
        }
    })
}

/// Open a dedicated listener connection, `LISTEN`, then conservatively flush
/// the local caches: anything committed while this process was not listening
/// was missed, so every cached authorization is suspect. Returns `None` (after
/// logging) when the connection or `LISTEN` fails.
async fn connect_and_flush(
    pool: &PgPool,
    handles: &CacheInvalidationHandles,
) -> Option<PgListener> {
    let mut listener = match PgListener::connect_with(pool).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = %e, "cache-invalidation listener connect failed");
            return None;
        }
    };
    if let Err(e) = listener
        .listen_all([
            CACHE_INVALIDATION_CHANNEL,
            CONDA_REPODATA_INVALIDATION_CHANNEL,
            AGE_GATE_INVALIDATION_CHANNEL,
            FORMAT_INDEX_INVALIDATION_CHANNEL,
            QUARANTINE_CONFIG_INVALIDATION_CHANNEL,
        ])
        .await
    {
        tracing::warn!(error = %e, "cache-invalidation LISTEN failed");
        return None;
    }
    counter!("ak_cache_invalidation_reconnects_total").increment(1);
    conservative_flush_all(handles).await;
    tracing::info!(
        channel = CACHE_INVALIDATION_CHANNEL,
        "cache-invalidation listener established"
    );
    Some(listener)
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Instant;

    use tokio::sync::RwLock;

    use super::*;
    use crate::api::CachedRepo;
    use crate::services::auth_service;
    use crate::services::npm_packument_cache;

    /// The permission service needs a pool at construction time but these
    /// tests never touch the database: `connect_lazy` defers any real
    /// connection until first use, which never happens here.
    fn lazy_permission_service() -> Arc<PermissionService> {
        let pool = PgPool::connect_lazy("postgresql://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool construction must not fail");
        Arc::new(PermissionService::new(pool))
    }

    fn test_handles() -> CacheInvalidationHandles {
        CacheInvalidationHandles {
            repo_cache: Arc::new(RwLock::new(HashMap::new())),
            repo_miss_cache: Arc::new(RwLock::new(HashMap::new())),
            permission_service: lazy_permission_service(),
            npm_packument_cache: None,
            cargo_index_cache: None,
        }
    }

    /// An in-process packument cache with a generous fresh window, so a
    /// still-cached entry can only disappear through an invalidation.
    fn in_process_packument_cache() -> Arc<npm_packument_cache::NpmPackumentCache> {
        Arc::new(npm_packument_cache::NpmPackumentCache::new(
            Arc::new(npm_packument_cache::InProcessPackumentCache::new(
                std::time::Duration::from_secs(600),
            )),
            std::time::Duration::from_secs(300),
        ))
    }

    fn cached_packument_entry() -> npm_packument_cache::CachedPackument {
        npm_packument_cache::CachedPackument {
            bytes: bytes::Bytes::from_static(b"{}"),
            content_type: "application/json".to_string(),
            content_encoding: None,
            etag: "\"test-etag\"".to_string(),
        }
    }

    fn cached_repo(key: &str, is_public: bool) -> CachedRepo {
        CachedRepo {
            id: Uuid::new_v4(),
            format: "generic".to_string(),
            repo_type: "local".to_string(),
            upstream_url: None,
            storage_path: format!("/data/{key}"),
            storage_backend: "filesystem".to_string(),
            visibility: if is_public {
                crate::models::repository::RepositoryVisibility::Public
            } else {
                crate::models::repository::RepositoryVisibility::Private
            },
            index_upstream_url: None,
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        }
    }

    async fn warm_repo_cache(handles: &CacheInvalidationHandles, key: &str) {
        handles
            .repo_cache
            .write()
            .await
            .insert(key.to_string(), (cached_repo(key, true), Instant::now()));
    }

    async fn repo_cache_contains(handles: &CacheInvalidationHandles, key: &str) -> bool {
        handles.repo_cache.read().await.contains_key(key)
    }

    // -- payload contract ---------------------------------------------------

    /// Round-trip every known variant through the envelope JSON the triggers
    /// emit. The serialized form is also asserted structurally so the SQL
    /// trigger payloads (written by hand in migration 142) and this parser
    /// cannot silently drift apart.
    #[test]
    fn parse_round_trips_every_known_variant() {
        let token_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let events = vec![
            InvalidationEvent::ApiTokenRevoked { token_id },
            InvalidationEvent::UserApiTokensInvalidated { user_id },
            InvalidationEvent::RepositoryChanged {
                old_key: "repo-a".to_string(),
                new_key: "repo-b".to_string(),
            },
            InvalidationEvent::RepositoryDeleted {
                key: "repo-a".to_string(),
            },
            InvalidationEvent::PermissionsChanged,
            InvalidationEvent::NpmPackumentInvalidated {
                repo_keys: vec!["npm-local".to_string(), "npm-virtual".to_string()],
                package: "@acme/webapp".to_string(),
            },
            InvalidationEvent::UpstreamFilterChanged {
                repo_id: Uuid::new_v4(),
            },
            InvalidationEvent::QuarantineConfigChanged {
                repo_id: Uuid::new_v4(),
            },
        ];
        for event in events {
            let payload = serde_json::to_string(&InvalidationEnvelope {
                v: CACHE_INVALIDATION_VERSION,
                event: event.clone(),
            })
            .expect("envelope must serialize");
            let parsed = parse_invalidation_payload(&payload)
                .unwrap_or_else(|e| panic!("payload {payload} must parse, got: {e}"));
            assert_eq!(parsed, event, "round-trip mismatch for {payload}");
        }
    }

    /// #4399: the application-side upstream-filter event round-trips through
    /// the listener's parser, and applying it is accepted by every replica.
    #[tokio::test]
    async fn upstream_filter_changed_payload_parses_and_applies() {
        let repo_id = Uuid::new_v4();
        let payload = upstream_filter_changed_payload(repo_id);
        assert!(
            payload.contains(r#""kind":"upstream_filter_changed""#),
            "{payload}"
        );
        let event = parse_invalidation_payload(&payload).expect("payload parses");
        assert_eq!(event, InvalidationEvent::UpstreamFilterChanged { repo_id });
        apply_invalidation_event(&test_handles(), &event).await;
    }

    #[test]
    fn parse_matches_the_exact_trigger_payload_shape() {
        let token_id = Uuid::new_v4();
        let payload = format!(r#"{{"v":1,"kind":"api_token_revoked","token_id":"{token_id}"}}"#);
        assert_eq!(
            parse_invalidation_payload(&payload),
            Ok(InvalidationEvent::ApiTokenRevoked { token_id })
        );
        assert_eq!(
            parse_invalidation_payload(r#"{"v":1,"kind":"permissions_changed"}"#),
            Ok(InvalidationEvent::PermissionsChanged)
        );
        assert_eq!(
            parse_invalidation_payload(
                r#"{"v":1,"kind":"npm_packument_invalidated","repo_keys":["npm-local","npm-virtual"],"package":"@acme/webapp"}"#
            ),
            Ok(InvalidationEvent::NpmPackumentInvalidated {
                repo_keys: vec!["npm-local".to_string(), "npm-virtual".to_string()],
                package: "@acme/webapp".to_string(),
            })
        );
    }

    #[test]
    fn parse_rejects_malformed_unknown_and_wrong_version_payloads() {
        for bad in [
            "not json at all",
            "{}",
            r#"{"v":1}"#,
            r#"{"v":1,"kind":"totally_unknown_kind"}"#,
            r#"{"kind":"permissions_changed"}"#,
            r#"{"v":2,"kind":"permissions_changed"}"#,
            r#"{"v":1,"kind":"api_token_revoked"}"#,
        ] {
            assert!(
                parse_invalidation_payload(bad).is_err(),
                "payload must be rejected: {bad}"
            );
        }
    }

    // -- apply behavior -----------------------------------------------------

    #[tokio::test]
    async fn applying_repository_changed_evicts_old_and_new_keys_only() {
        let handles = test_handles();
        warm_repo_cache(&handles, "repo-old").await;
        warm_repo_cache(&handles, "repo-new").await;
        warm_repo_cache(&handles, "repo-unrelated").await;

        apply_invalidation_event(
            &handles,
            &InvalidationEvent::RepositoryChanged {
                old_key: "repo-old".to_string(),
                new_key: "repo-new".to_string(),
            },
        )
        .await;

        assert!(!repo_cache_contains(&handles, "repo-old").await);
        assert!(!repo_cache_contains(&handles, "repo-new").await);
        assert!(
            repo_cache_contains(&handles, "repo-unrelated").await,
            "unrelated cache entries must survive a targeted eviction"
        );
    }

    #[tokio::test]
    async fn applying_repository_deleted_evicts_the_key() {
        let handles = test_handles();
        warm_repo_cache(&handles, "repo-doomed").await;

        apply_invalidation_event(
            &handles,
            &InvalidationEvent::RepositoryDeleted {
                key: "repo-doomed".to_string(),
            },
        )
        .await;

        assert!(!repo_cache_contains(&handles, "repo-doomed").await);
    }

    #[tokio::test]
    async fn applying_api_token_revoked_marks_the_token_in_the_global_set() {
        let handles = test_handles();
        let token_id = Uuid::new_v4();
        assert!(!auth_service::is_api_token_revoked_in_cache(token_id));

        apply_invalidation_event(&handles, &InvalidationEvent::ApiTokenRevoked { token_id }).await;

        assert!(
            auth_service::is_api_token_revoked_in_cache(token_id),
            "the local revoked-token set must reject cache hits for this token"
        );
    }

    #[tokio::test]
    async fn applying_user_api_tokens_invalidated_stamps_the_global_watermark() {
        let handles = test_handles();
        let user_id = Uuid::new_v4();
        let cached_before_event = Instant::now();
        assert!(!auth_service::is_user_api_tokens_invalidated_after(
            user_id,
            cached_before_event
        ));

        apply_invalidation_event(
            &handles,
            &InvalidationEvent::UserApiTokensInvalidated { user_id },
        )
        .await;

        assert!(
            auth_service::is_user_api_tokens_invalidated_after(user_id, cached_before_event),
            "cache entries older than the event must be rejected on hit"
        );
    }

    /// #2490: applying the npm event must drop every cached variant of the
    /// package in every listed repository, and nothing else. The scopes are
    /// repository ids (GHSA-r6vp-hhh9-xm97); a key-scoped scope from a replica
    /// on the previous release is ignored.
    #[tokio::test]
    async fn applying_npm_packument_invalidated_evicts_listed_repo_keys_only() {
        let cache = in_process_packument_cache();
        let mut handles = test_handles();
        handles.npm_packument_cache = Some(cache.clone());
        let (local, virtual_repo, other) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());

        // Both Accept variants of the target package in the hosting repo and
        // a containing virtual, plus two bystanders (other package, other
        // repo).
        let mut targeted = Vec::new();
        for repo_id in [local, virtual_repo] {
            for abbreviated in [false, true] {
                let key = npm_packument_cache::cache_key(
                    repo_id,
                    "@acme/webapp",
                    abbreviated,
                    false,
                    "http://a",
                );
                cache.store(&key, cached_packument_entry()).await;
                targeted.push(key);
            }
        }
        let bystanders = [
            npm_packument_cache::cache_key(virtual_repo, "other-pkg", false, false, "http://a"),
            npm_packument_cache::cache_key(other, "@acme/webapp", false, false, "http://a"),
        ];
        for key in &bystanders {
            cache.store(key, cached_packument_entry()).await;
        }

        apply_invalidation_event(
            &handles,
            &InvalidationEvent::NpmPackumentInvalidated {
                repo_keys: vec![
                    local.to_string(),
                    "npm-local-from-an-older-replica".to_string(),
                    virtual_repo.to_string(),
                ],
                package: "@acme/webapp".to_string(),
            },
        )
        .await;

        for key in &targeted {
            assert!(
                cache.lookup(key).await.is_none(),
                "cached variant must be evicted by the cross-replica event: {key}"
            );
        }
        for key in &bystanders {
            assert!(
                cache.lookup(key).await.is_some(),
                "unrelated cache entries must survive a targeted eviction: {key}"
            );
        }
    }

    /// A replica with the packument cache disabled must apply the event as a
    /// no-op, not panic or flush other caches.
    #[tokio::test]
    async fn applying_npm_packument_invalidated_without_cache_is_a_noop() {
        let handles = test_handles();
        warm_repo_cache(&handles, "repo-bystander").await;

        apply_invalidation_event(
            &handles,
            &InvalidationEvent::NpmPackumentInvalidated {
                repo_keys: vec!["npm-local".to_string()],
                package: "widget".to_string(),
            },
        )
        .await;

        assert!(repo_cache_contains(&handles, "repo-bystander").await);
    }

    // -- npm payload chunking -------------------------------------------------

    /// Every emitted payload must stay under the Postgres NOTIFY bound, parse
    /// back, and together cover exactly the input repo keys in order.
    #[test]
    fn npm_payloads_chunk_under_the_notify_bound_and_round_trip() {
        let repo_keys: Vec<String> = (0..200).map(|i| format!("npm-virtual-{i:0>200}")).collect();
        let payloads = npm_packument_invalidation_payloads(&repo_keys, "@acme/webapp");

        assert!(
            payloads.len() > 1,
            "200 x ~200-byte keys must not fit one payload"
        );
        let mut reassembled = Vec::new();
        for payload in &payloads {
            assert!(
                payload.len() <= NOTIFY_PAYLOAD_SOFT_MAX_BYTES,
                "payload of {} bytes exceeds the soft bound",
                payload.len()
            );
            match parse_invalidation_payload(payload) {
                Ok(InvalidationEvent::NpmPackumentInvalidated { repo_keys, package }) => {
                    assert_eq!(package, "@acme/webapp");
                    reassembled.extend(repo_keys);
                }
                other => panic!("chunked payload must parse back to the npm event, got {other:?}"),
            }
        }
        assert_eq!(
            reassembled, repo_keys,
            "chunking must preserve every repo key exactly once, in order"
        );
    }

    #[test]
    fn npm_payloads_single_chunk_for_the_common_case() {
        let repo_keys = vec!["npm-local".to_string(), "npm-virtual".to_string()];
        let payloads = npm_packument_invalidation_payloads(&repo_keys, "widget");
        assert_eq!(payloads.len(), 1);
        assert_eq!(
            parse_invalidation_payload(&payloads[0]),
            Ok(InvalidationEvent::NpmPackumentInvalidated {
                repo_keys,
                package: "widget".to_string(),
            })
        );
    }

    // -- age gate decision payload (#6345) -----------------------------------

    #[test]
    fn age_gate_decision_payload_round_trips() {
        let repo_id = Uuid::new_v4();
        let virtual_ids = vec![Uuid::new_v4(), Uuid::new_v4()];
        assert_eq!(
            parse_invalidation_payload(&age_gate_decision_changed_payload(
                repo_id,
                Some(virtual_ids.clone())
            )),
            Ok(InvalidationEvent::AgeGateDecisionChanged {
                repo_id,
                virtual_ids: Some(virtual_ids),
            })
        );
    }

    /// Too many Virtuals for one notification degrade to "every Virtual",
    /// never to an undeliverable payload or a truncated list.
    #[test]
    fn age_gate_decision_payload_over_the_bound_means_every_virtual() {
        let repo_id = Uuid::new_v4();
        let many: Vec<Uuid> = (0..400).map(|_| Uuid::new_v4()).collect();
        let payload = age_gate_decision_changed_payload(repo_id, Some(many));
        assert!(payload.len() <= NOTIFY_PAYLOAD_SOFT_MAX_BYTES);
        assert_eq!(
            parse_invalidation_payload(&payload),
            Ok(InvalidationEvent::AgeGateDecisionChanged {
                repo_id,
                virtual_ids: None,
            })
        );
    }

    // -- repository-created payload (#3750) ----------------------------------

    /// The create emitter must reuse the trigger's own wire shape so a replica
    /// on the old code path handles it with no new arm and no version bump.
    #[test]
    fn repository_created_payload_parses_as_a_repository_changed_event() {
        let payload = repository_created_invalidation_payload("k");
        assert_eq!(
            parse_invalidation_payload(&payload),
            Ok(InvalidationEvent::RepositoryChanged {
                old_key: "k".to_string(),
                new_key: "k".to_string(),
            }),
            "a create must look exactly like the migration-142 UPDATE trigger's \
             non-rename payload"
        );
        assert!(
            payload.contains("\"kind\":\"repository_changed\"") && payload.contains("\"v\":1"),
            "payload must carry the trigger's kind and version verbatim: {payload}"
        );
    }

    /// End of the chain the emitter exists for: the payload a create publishes
    /// must clear the receiving replica's NEGATIVE cache entry, not just the
    /// positive one — that tombstone is the whole reason a create now notifies.
    #[tokio::test]
    async fn repository_created_payload_evicts_a_negative_cache_entry() {
        let handles = test_handles();
        handles
            .repo_miss_cache
            .write()
            .await
            .insert("repo-new".to_string(), std::time::Instant::now());
        warm_repo_cache(&handles, "repo-bystander").await;

        handle_notification_payload(
            &handles,
            &repository_created_invalidation_payload("repo-new"),
        )
        .await;

        assert!(
            !handles
                .repo_miss_cache
                .read()
                .await
                .contains_key("repo-new"),
            "a created repository must drop this replica's 'no such repository' entry"
        );
        assert!(
            repo_cache_contains(&handles, "repo-bystander").await,
            "eviction must stay scoped to the created key"
        );
    }

    // -- unparseable payloads must fail closed -------------------------------

    #[tokio::test]
    async fn malformed_payload_triggers_a_conservative_flush() {
        let handles = test_handles();
        warm_repo_cache(&handles, "repo-flush-on-garbage").await;

        handle_notification_payload(&handles, "certainly { not json").await;

        assert!(
            !repo_cache_contains(&handles, "repo-flush-on-garbage").await,
            "an unparseable payload must flush caches, not be ignored"
        );
    }

    #[tokio::test]
    async fn valid_payload_is_applied_not_flushed() {
        let handles = test_handles();
        warm_repo_cache(&handles, "repo-hit").await;
        warm_repo_cache(&handles, "repo-bystander").await;

        handle_notification_payload(
            &handles,
            r#"{"v":1,"kind":"repository_deleted","key":"repo-hit"}"#,
        )
        .await;

        assert!(!repo_cache_contains(&handles, "repo-hit").await);
        assert!(
            repo_cache_contains(&handles, "repo-bystander").await,
            "a valid targeted event must not degrade into a full flush"
        );
    }

    #[tokio::test]
    async fn conservative_flush_empties_the_repo_cache() {
        let handles = test_handles();
        warm_repo_cache(&handles, "repo-a").await;
        warm_repo_cache(&handles, "repo-b").await;

        conservative_flush_all(&handles).await;

        assert!(handles.repo_cache.read().await.is_empty());
    }

    // ---- #6606: Cargo index and Maven metadata fanout ----

    #[test]
    fn format_index_payloads_round_trip_and_stay_under_the_bound_6606() {
        let keys = vec!["crates".to_string(), "crates-virtual".to_string()];
        let crates: Vec<String> = (0..400).map(|i| format!("crate-name-{i:04}")).collect();
        let payloads = cargo_index_invalidation_payloads(&keys, &crates);
        assert!(payloads.len() > 1, "400 crates must be split");
        let mut seen = Vec::new();
        for p in &payloads {
            assert!(p.len() <= NOTIFY_PAYLOAD_SOFT_MAX_BYTES, "{}", p.len());
            match parse_invalidation_payload(p).expect("parses") {
                InvalidationEvent::CargoIndexInvalidated { repo_keys, crates } => {
                    assert_eq!(repo_keys, keys);
                    seen.extend(crates);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(seen, crates, "every crate is sent once, in order");

        let repo_id = Uuid::new_v4();
        let gas: Vec<(String, String)> = (0..300)
            .map(|i| ("com.example.group".to_string(), format!("artifact-{i:04}")))
            .collect();
        let virtuals = vec![Uuid::new_v4()];
        let payloads = maven_metadata_invalidation_payloads(repo_id, &gas, Some(virtuals.clone()));
        assert!(payloads.len() > 1, "300 GAs must be split");
        let mut seen = Vec::new();
        for p in &payloads {
            assert!(p.len() <= NOTIFY_PAYLOAD_SOFT_MAX_BYTES, "{}", p.len());
            match parse_invalidation_payload(p).expect("parses") {
                InvalidationEvent::MavenMetadataInvalidated {
                    repo_id: r,
                    gas,
                    virtual_ids,
                } => {
                    assert_eq!(r, repo_id);
                    assert_eq!(virtual_ids.as_deref(), Some(virtuals.as_slice()));
                    seen.extend(gas);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(seen, gas);

        // A Virtual list too long to fit next to one GA becomes "every Virtual".
        let many: Vec<Uuid> = (0..400).map(|_| Uuid::new_v4()).collect();
        let payloads = maven_metadata_invalidation_payloads(repo_id, &gas[..1], Some(many));
        assert_eq!(payloads.len(), 1);
        assert!(matches!(
            parse_invalidation_payload(&payloads[0]),
            Ok(InvalidationEvent::MavenMetadataInvalidated {
                virtual_ids: None,
                ..
            })
        ));
    }

    /// The receiving replica drops exactly the listed crates under the listed
    /// repository keys from its sparse-index cache.
    #[tokio::test]
    async fn received_cargo_event_drops_only_the_listed_index_entries_6606() {
        let cache: crate::api::IndexCache = Arc::new(RwLock::new(HashMap::new()));
        for key in [
            "crates:serde",
            "virtual:serde",
            "crates:tokio",
            "other:serde",
        ] {
            cache.write().await.insert(
                key.to_string(),
                (bytes::Bytes::from_static(b"{}"), Instant::now()),
            );
        }
        let handles = CacheInvalidationHandles {
            cargo_index_cache: Some(cache.clone()),
            ..test_handles()
        };
        let payloads = cargo_index_invalidation_payloads(
            &["crates".to_string(), "virtual".to_string()],
            &["serde".to_string()],
        );
        for p in &payloads {
            handle_notification_payload(&handles, p).await;
        }
        let mut left: Vec<String> = cache.read().await.keys().cloned().collect();
        left.sort();
        assert_eq!(left, ["crates:tokio", "other:serde"]);
    }

    /// #6606: a crate's index files cached on replica B are dropped when
    /// replica A invalidates them. Replica B is a second listener over the
    /// same database, with its own index cache. Before, only the replica
    /// handling the publish or delete dropped them; the others served the
    /// removed version for up to 300 s.
    #[tokio::test]
    async fn cargo_index_invalidation_reaches_the_other_replicas_6606() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _repo_key, _dir) = tdh::create_repo(&pool, "local", "cargo").await;
        let (virtual_id, _virtual_key, _vdir) = tdh::create_repo(&pool, "virtual", "cargo").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("virtual member");

        let cache_b: crate::api::IndexCache = Arc::new(RwLock::new(HashMap::new()));
        // Index entries are keyed by repository id (GHSA-r6vp-hhh9-xm97).
        for key in [format!("{repo_id}:serde"), format!("{virtual_id}:serde")] {
            cache_b
                .write()
                .await
                .insert(key, (bytes::Bytes::from_static(b"{}"), Instant::now()));
        }
        let shutdown = CancellationToken::new();
        let _listener_b = start_cache_invalidation_listener(
            pool.clone(),
            CacheInvalidationHandles {
                cargo_index_cache: Some(cache_b.clone()),
                permission_service: Arc::new(PermissionService::new(pool.clone())),
                ..test_handles()
            },
            shutdown.clone(),
        )
        .await;

        // Replica A drops its own entries and tells the others.
        let cache_a: crate::api::IndexCache = Arc::new(RwLock::new(HashMap::new()));
        crate::services::cache_invalidation::invalidate_crate_index_caches(
            &pool,
            &cache_a,
            repo_id,
            &["Serde".to_string()],
        )
        .await;

        let converged = tokio::time::timeout(Duration::from_secs(10), async {
            while !cache_b.read().await.is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        shutdown.cancel();
        for id in [virtual_id, repo_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        assert!(
            converged.is_ok(),
            "replica B still serves the crate's index from its cache: {:?}",
            cache_b.read().await.keys().collect::<Vec<_>>()
        );
    }

    /// #6606 follow-up: a repository inside many Virtuals with long keys
    /// cannot share one payload with even a single crate. The keys are split
    /// too, so every payload fits and every (key, crate) pair is sent once.
    #[test]
    fn cargo_payloads_split_long_repo_key_lists_6606() {
        let keys: Vec<String> = (0..120)
            .map(|i| format!("virtual-{i:03}-{}", "k".repeat(200)))
            .collect();
        let crates: Vec<String> = (0..60).map(|i| format!("crate-{i:02}")).collect();
        let payloads = cargo_index_invalidation_payloads(&keys, &crates);
        let mut pairs = Vec::new();
        for p in &payloads {
            assert!(p.len() <= NOTIFY_PAYLOAD_SOFT_MAX_BYTES, "{}", p.len());
            match parse_invalidation_payload(p).expect("parses") {
                InvalidationEvent::CargoIndexInvalidated { repo_keys, crates } => {
                    for key in &repo_keys {
                        for name in &crates {
                            pairs.push((key.clone(), name.clone()));
                        }
                    }
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        let mut want: Vec<(String, String)> = keys
            .iter()
            .flat_map(|k| crates.iter().map(move |c| (k.clone(), c.clone())))
            .collect();
        want.sort();
        pairs.sort();
        assert_eq!(pairs, want, "every pair exactly once");
        assert!(payloads.len() > 1);
    }

    // -- changes made on another replica ------------------------------------

    /// Whether `check` answers `want` within 10 s.
    async fn becomes<F, Fut>(want: bool, check: F) -> bool
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        for _ in 0..100 {
            if check().await == want {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    /// Moving a repository out of a project, and deleting the project, reach
    /// a replica that did not handle the change: grants inherited from the
    /// project stop at once instead of after the 30 s cache TTL. The change is
    /// written directly to the database, so only the trigger can announce it.
    #[tokio::test]
    async fn project_change_reaches_another_replica_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let (repo_id, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let handles = CacheInvalidationHandles {
            permission_service: Arc::new(PermissionService::new(pool.clone())),
            ..test_handles()
        };
        let shutdown = CancellationToken::new();
        let listener =
            start_cache_invalidation_listener(pool.clone(), handles.clone(), shutdown.clone())
                .await;

        let mut outcomes = Vec::new();
        for change in [
            "UPDATE repositories SET project_id = NULL WHERE project_id = $1",
            "DELETE FROM projects WHERE id = $1",
        ] {
            let project_id: Uuid =
                sqlx::query_scalar("INSERT INTO projects (key, name) VALUES ($1, $1) RETURNING id")
                    .bind(format!("inval-{}", Uuid::new_v4().simple()))
                    .fetch_one(&pool)
                    .await
                    .expect("create project");
            tdh::grant_permission(&pool, "user", user_id, "project", project_id, &["read"]).await;
            sqlx::query("UPDATE repositories SET project_id = $2 WHERE id = $1")
                .bind(repo_id)
                .bind(project_id)
                .execute(&pool)
                .await
                .expect("put the repository in the project");
            let may_read = || async {
                handles
                    .permission_service
                    .check_permission(user_id, "repository", repo_id, "read", false)
                    .await
                    .expect("permission check")
            };
            let granted = becomes(true, may_read).await;
            sqlx::query(change)
                .bind(project_id)
                .execute(&pool)
                .await
                .expect("take the repository out of the project");
            let withdrawn = becomes(false, may_read).await;
            outcomes.push((change, granted, withdrawn));
            let _ = sqlx::query("DELETE FROM permissions WHERE target_id = $1")
                .bind(project_id)
                .execute(&pool)
                .await;
            let _ = sqlx::query("DELETE FROM projects WHERE id = $1")
                .bind(project_id)
                .execute(&pool)
                .await;
        }
        shutdown.cancel();
        let _ = listener.await;
        tdh::cleanup(&pool, repo_id, user_id).await;

        for (change, granted, withdrawn) in outcomes {
            assert!(granted, "control: the project grant applies ({change})");
            assert!(withdrawn, "the inherited grant must stop ({change})");
        }
    }

    /// Quarantine settings written on another replica are used here at once,
    /// for a write and for a removal of the setting.
    #[tokio::test]
    async fn quarantine_settings_change_reaches_another_replica_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::quarantine_service::resolve_config;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let (repo_id, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let shutdown = CancellationToken::new();
        let listener =
            start_cache_invalidation_listener(pool.clone(), test_handles(), shutdown.clone()).await;

        // The setting is the opposite of the instance default, so both steps
        // are visible whatever the environment sets.
        let default = resolve_config(&pool, repo_id).await.enabled;
        let enabled = || async { resolve_config(&pool, repo_id).await.enabled };
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'quarantine_enabled', $2)",
        )
        .bind(repo_id)
        .bind((!default).to_string())
        .execute(&pool)
        .await
        .expect("write the setting");
        let written = becomes(!default, enabled).await;
        sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("remove the setting");
        let removed = becomes(default, enabled).await;

        shutdown.cancel();
        let _ = listener.await;
        tdh::cleanup(&pool, repo_id, user_id).await;
        assert!(written, "a setting written elsewhere must apply here");
        assert!(removed, "a setting removed elsewhere must stop here");
    }
}
