//! HTTP request handlers.

use axum::http::HeaderMap;

/// Request marker set by peer replication writes. Receiving handlers use this
/// to avoid queuing the replicated write back to the origin peer.
///
/// The marker is a client-set header, so it is a routing hint only (sync-loop
/// suppression, the OCI replication routes' entry check). It never grants a
/// privilege on its own: every replication *exemption* goes through
/// [`trusted_peer_replication`] (#5455).
pub(crate) fn is_replication_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-artifact-keeper-replication")
        .and_then(|value| value.to_str().ok())
        .map(|value| matches!(value.to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        .unwrap_or(false)
}

/// Whether this request is a peer replication that may take a replication
/// exemption: skipping the storage quota, bringing the source row's metadata
/// instead of the server deriving it, refreshing an identical or mutable
/// replicated row in place, deleting a released (immutable) artifact, or
/// writing to and deleting from an MCP registry through the generic routes.
///
/// The one decision for every such exemption (#5455), so the chunked, raw,
/// multipart, delete and immutability paths cannot drift apart. The
/// replication header is client-set, so it must accompany an independently
/// authenticated peer identity. Nothing binds an inbound credential to a
/// registered peer (`peer_instances.api_key` is the key this instance
/// presents to that peer, not the one the peer presents here); a peer link
/// is set up with an instance administrator's token on the receiving side,
/// and an administrator can already override every one of these checks, so
/// the administrator is the peer identity. A service account is an ordinary
/// writer: with the header it gets exactly what it gets without it.
///
/// Fan-out suppression (not queuing a replicated write back out to peers)
/// stays keyed on the raw header ([`is_replication_request`]) by design. A
/// writer that forges it can only keep its own write from fanning out, which
/// it could equally do by not writing; keying it on this decision instead
/// would make a peer whose key is a service-account token push every write it
/// receives straight back to the origin, a replication loop.
pub(crate) fn trusted_peer_replication(
    auth: &crate::api::middleware::auth::AuthExtension,
    headers: &HeaderMap,
) -> bool {
    trusted_peer_replication_marked(auth, is_replication_request(headers))
}

/// [`trusted_peer_replication`] for a call site whose replication marker is
/// not (only) the request header: a chunked upload session records the
/// marker at creation and the completion request may not repeat it.
pub(crate) fn trusted_peer_replication_marked(
    auth: &crate::api::middleware::auth::AuthExtension,
    marked: bool,
) -> bool {
    if marked && !auth.is_admin {
        warn_ignored_replication_header(auth);
    }
    marked && auth.is_admin
}

/// Seconds between two [`warn_ignored_replication_header`] lines, so a peer
/// pushing a backlog under the wrong key logs once a minute, not per request.
const IGNORED_REPLICATION_WARN_INTERVAL_SECS: i64 = 60;

/// Unix seconds of the last [`warn_ignored_replication_header`] line.
static IGNORED_REPLICATION_LAST_WARN: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(i64::MIN);

/// Whether a throttled warning last written at `last` is due again at `now`.
fn throttled_warn_due(last: i64, now: i64, interval: i64) -> bool {
    last == i64::MIN || now.saturating_sub(last) >= interval
}

/// Rate-limited operator hint (#5455): a request carried the replication
/// header under a credential that is not an administrator's, so it was
/// handled as an ordinary write. Usually a peer link whose key here is a
/// service-account token.
fn warn_ignored_replication_header(auth: &crate::api::middleware::auth::AuthExtension) {
    use std::sync::atomic::Ordering;
    let now = chrono::Utc::now().timestamp();
    let last = IGNORED_REPLICATION_LAST_WARN.load(Ordering::Relaxed);
    if !throttled_warn_due(last, now, IGNORED_REPLICATION_WARN_INTERVAL_SECS) {
        return;
    }
    if IGNORED_REPLICATION_LAST_WARN
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    tracing::warn!(
        user_id = %auth.user_id,
        username = %auth.username,
        service_account = auth.is_service_account,
        "replication header from non-admin principal ignored; re-issue the peer key as an \
         administrator token"
    );
}

/// Queue push sync tasks for a freshly committed hosted upload so every
/// subscribed push/mirror peer receives it (#4725).
///
/// The native-format handlers write their artifact rows directly, so they do
/// not pass through `ArtifactService::finalize_upload`, which queues these
/// tasks for the generic upload path. This helper is the shared replacement:
/// call it once the artifact row (and its metadata) is committed, with the
/// request's headers so a peer replication write is never fanned back out to
/// other peers.
pub(crate) async fn queue_push_sync_tasks_for_upload(
    db: &sqlx::PgPool,
    headers: &HeaderMap,
    repository_id: uuid::Uuid,
    artifact_id: uuid::Uuid,
    path: &str,
    size_bytes: i64,
) {
    if is_replication_request(headers) {
        return;
    }
    queue_push_sync_tasks_now(db, repository_id, artifact_id, path, size_bytes).await;
}

/// [`queue_push_sync_tasks_for_upload`] for a call site that already knows the
/// write is not a replication (it threaded an `enqueue_sync_tasks: bool` down
/// from its handler instead of the `HeaderMap`).
pub(crate) async fn queue_push_sync_tasks_now(
    db: &sqlx::PgPool,
    repository_id: uuid::Uuid,
    artifact_id: uuid::Uuid,
    path: &str,
    size_bytes: i64,
) {
    crate::services::peer_instance_service::PeerInstanceService::new(db.clone())
        .queue_push_sync_tasks(&crate::services::peer_instance_service::PublishedArtifact {
            id: artifact_id,
            repository_id,
            path,
            size_bytes,
            created_at: chrono::Utc::now(),
        })
        .await;
}

/// Remove any soft-deleted artifact at `(repository_id, path)`, so that a
/// subsequent INSERT won't violate the UNIQUE constraint, for a write whose
/// new row stores its bytes under `new_storage_key` (#5675): a purged row that
/// named another key (a Git LFS object stored under the legacy flat key before #5672,
/// re-pushed under its repository-scoped key) hands that key to the storage
/// GC as a candidate, the way a conditional replace does
/// (`record_replaced_object_gc_candidate`). Without it the old object was an
/// orphan the row-driven GC no longer saw. The candidate sweep deletes the
/// object only if nothing else references the key. A purged release is recorded
/// in [`crate::services::release_ledger`] in the same transaction, and a
/// failure fails the write (GHSA-2f3m-rx6c-qp6f).
pub async fn cleanup_soft_deleted_artifact_reclaiming(
    db: &sqlx::PgPool,
    repository_id: uuid::Uuid,
    location: &crate::storage::StorageLocation,
    path: &str,
    new_storage_key: &str,
) -> crate::error::Result<()> {
    use crate::error::AppError;
    let scope = crate::services::storage_gc_service::oci_gc_candidate_scope(location);
    let mut tx = db.begin().await.map_err(AppError::from)?;
    // The row lock before the candidate slot, the order storage GC takes them.
    let old_key = crate::services::release_ledger::lock_deleted_row(&mut tx, repository_id, path)
        .await
        .map_err(AppError::from)?;
    if let Some(old_key) = old_key.filter(|key| key != new_storage_key) {
        sqlx::query(
            "INSERT INTO oci_gc_candidates \
                 (storage_key, storage_backend, storage_path, source_repository_id) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (storage_backend, storage_path, storage_key) DO NOTHING",
        )
        .bind(&old_key)
        .bind(&scope.backend)
        .bind(&scope.path)
        .bind(repository_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from)?;
    }
    crate::services::release_ledger::purge_deleted_row(&mut tx, None, repository_id, path)
        .await
        .map_err(AppError::from)?;
    tx.commit().await.map_err(AppError::from)
}

/// Remove any soft-deleted artifact at `(repository_id, path)` so a subsequent
/// INSERT won't violate `UNIQUE(repository_id, path)` — UNLESS the coordinate is
/// a *released* one AND the incoming bytes differ from the tombstoned bytes.
///
/// This is the pre-insert chokepoint the format handlers that do their own
/// INSERT (cargo / maven / npm / nuget / conan / composer / conda) share, and it
/// mirrors the release-immutability backstop in
/// [`ArtifactService::upload_with_sync_options`] for the service-backed paths.
///
/// A coordinate is *released* (immutable) when a prior row exists there AND the
/// path is not a format's genuinely in-place-rewritten index file
/// (`maven-metadata.xml`, npm packument, OCI tag, ...). The structural
/// [`cache_classifier`] supplies the index/immutable distinction; for the
/// default-format families (Nuget / Conan / Composer / Generic / ...) every
/// stored path is a release coordinate, so a versioned re-upload is protected
/// too. Re-uploading the IDENTICAL bytes (idempotent republish / undelete) and
/// genuine mutable index files are always allowed — the purge proceeds as
/// before.
///
/// The purge commits before the caller has stored anything, so a purged
/// release is recorded in [`crate::services::release_ledger`] in the same
/// transaction: a publish that fails afterwards (a quota, a storage error)
/// leaves the version reserved for its own bytes, not free for others
/// (GHSA-2f3m-rx6c-qp6f). An error here fails the publish.
pub async fn cleanup_soft_deleted_artifact_checked(
    db: &sqlx::PgPool,
    format: &crate::models::repository::RepositoryFormat,
    repository_id: uuid::Uuid,
    path: &str,
    new_checksum_sha256: &str,
) -> crate::error::Result<()> {
    refuse_trashed_release_swap(db, format, repository_id, path, new_checksum_sha256).await?;
    use crate::error::AppError;
    use crate::services::release_ledger;
    let mut tx = db.begin().await.map_err(AppError::from)?;
    let purged = release_ledger::purge_deleted_row(&mut tx, Some(format), repository_id, path)
        .await
        .map_err(AppError::from)?;
    // Decided again on the row removed: one trashed since the check above is
    // put back by the rollback.
    if purged.is_some_and(|row| {
        release_ledger::is_release_row(format, path, row.version.as_deref())
            && !row
                .checksum_sha256
                .trim()
                .eq_ignore_ascii_case(new_checksum_sha256)
    }) {
        return Err(AppError::Conflict(
            "Artifact version already exists and is immutable".to_string(),
        ));
    }
    tx.commit().await.map_err(AppError::from)
}

/// The check half of [`cleanup_soft_deleted_artifact_checked`], purging
/// nothing: `Conflict` when a trashed *released* row sits at
/// `(repository_id, path)` with a checksum other than `new_checksum_sha256`,
/// or, once storage GC has removed the trashed row, when the release it
/// recorded there has other bytes ([`crate::services::release_ledger`]).
/// A copy that writes its object before it may clear the tombstone (a
/// promotion re-uses the source's storage key, which on a per-repository
/// filesystem backend is the trashed row's key) runs this before the write
/// (GHSA-2f3m-rx6c-qp6f).
pub async fn refuse_trashed_release_swap(
    db: &sqlx::PgPool,
    format: &crate::models::repository::RepositoryFormat,
    repository_id: uuid::Uuid,
    path: &str,
    new_checksum_sha256: &str,
) -> crate::error::Result<()> {
    use crate::error::AppError;
    use crate::services::cache_classifier;

    // Genuine in-place index files (a format's mutable pointers) are always
    // freely re-uploadable; everything else is a candidate release coordinate.
    if !cache_classifier::is_explicitly_mutable_index(format, path) {
        // Inspect the tombstone (if any) BEFORE it is purged.
        let prior = sqlx::query!(
            "SELECT checksum_sha256, version FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = true",
            repository_id,
            path
        )
        .fetch_optional(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        match prior {
            // Released = versioned coordinate or structurally immutable path.
            Some(prior) => {
                let is_released = crate::services::release_ledger::is_release_row(
                    format,
                    path,
                    prior.version.as_deref(),
                );
                if is_released
                    && !prior
                        .checksum_sha256
                        .eq_ignore_ascii_case(new_checksum_sha256)
                {
                    return Err(AppError::Conflict(
                        "Artifact version already exists and is immutable".to_string(),
                    ));
                }
            }
            // Storage GC removed the trash row: the release it recorded
            // keeps the coordinate.
            None => {
                crate::services::release_ledger::refuse_other_bytes(
                    db,
                    repository_id,
                    path,
                    new_checksum_sha256,
                )
                .await?
            }
        }
    }
    Ok(())
}

/// How a format decides that two version strings name one release, for the
/// checks keyed on name and version rather than path (GHSA-2f3m-rx6c-qp6f).
/// Each compares the way the format's clients resolve a version, so a
/// spelling the client treats as the same release is the same release here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionIdentity {
    /// The version string as stored (Chef, CocoaPods, JetBrains, Pub,
    /// Swift, VS Code): their downloads match the version exactly, and only
    /// the name case-insensitively.
    Exact,
    /// Composer's `VersionParser::normalize`: a leading `v`, missing numeric
    /// parts and the separator before a stability suffix do not count, so
    /// `v1.0`, `1.0.0` and `1.0.0.0` are one release. Branch versions
    /// (`dev-*`, `*-dev`) are pointers, not releases: [`Self::is_release`]
    /// is false for them, as Maven's `-SNAPSHOT` stays rewritable.
    Composer,
    /// SemVer with build metadata ignored (`1.0.0+x` is `1.0.0`), as Cargo
    /// and crates.io match versions.
    SemverIgnoringBuild,
}

impl VersionIdentity {
    /// The identity of the formats whose release is a name and a version
    /// rather than a path; `None` for the path-keyed ones.
    pub fn of_format(format: &crate::models::repository::RepositoryFormat) -> Option<Self> {
        use crate::models::repository::RepositoryFormat as F;
        match format {
            F::Chef | F::Cocoapods | F::Jetbrains | F::Pub | F::Swift | F::Vscode => {
                Some(Self::Exact)
            }
            F::Composer => Some(Self::Composer),
            F::Cargo => Some(Self::SemverIgnoringBuild),
            _ => None,
        }
    }

    /// The comparison key of `version`.
    pub fn key(self, version: &str) -> String {
        let version = version.trim();
        match self {
            Self::Exact => version.to_string(),
            Self::SemverIgnoringBuild => match version.split_once('+') {
                Some((release, _)) => release.to_string(),
                None => version.to_string(),
            },
            // A branch version keeps its spelling: `1.x-dev` and `1.0.x-dev`,
            // or `dev-Feature` and `dev-feature`, are different branches.
            Self::Composer if !self.is_release(version) => version.to_string(),
            Self::Composer => composer_version_key(&version.to_ascii_lowercase()),
        }
    }

    /// Whether `version` names a release, which a trashed copy keeps
    /// immutable. Composer branch versions do not.
    pub fn is_release(self, version: &str) -> bool {
        let lower = version.trim().to_ascii_lowercase();
        !(self == Self::Composer && (lower.starts_with("dev-") || lower.ends_with("-dev")))
    }
}

/// Composer's normal form of a lowercased version (`VersionParser::normalize`
/// for the forms a package can publish): drop `+build` metadata, strip a
/// leading `v` before a digit, pad the numeric part to four components, and
/// spell a stability suffix one way (`b1`, `-beta.1` and `beta1` are all
/// `-beta1`; `-stable` is no suffix). Anything else is compared as given.
fn composer_version_key(lower: &str) -> String {
    let lower = lower.split_once('+').map_or(lower, |(release, _)| release);
    let unprefixed = lower
        .strip_prefix('v')
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(lower);
    let end = unprefixed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(unprefixed.len());
    let (numeric, suffix) = unprefixed.split_at(end);
    let mut parts: Vec<&str> = numeric.trim_end_matches('.').split('.').collect();
    if parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return lower.to_string();
    }
    parts.resize(4, "0");
    let suffix = suffix.trim_start_matches(['-', '_', '.']);
    let word_end = suffix
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(suffix.len());
    let (word, number) = suffix.split_at(word_end);
    let word = match word {
        "b" => "beta",
        "a" => "alpha",
        "p" | "pl" => "patch",
        "stable" => "",
        other => other,
    };
    let number: String = number.chars().filter(|c| !matches!(c, '.' | '-')).collect();
    if word.is_empty() && number.is_empty() {
        parts.join(".")
    } else {
        format!("{}-{word}{number}", parts.join("."))
    }
}

/// A row of the same release that a name-and-version check found at a path
/// other than the publish's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionTaken {
    /// A live row: the format's usual "already exists" 409.
    Live,
    /// Only trashed rows: [`TRASHED_VERSION_MESSAGE`].
    Trashed,
    /// No row, but the release was recorded when its trash row was removed,
    /// at this path: [`crate::services::release_ledger::reserved_release_message`].
    Reserved(String),
}

impl VersionTaken {
    /// The 409 of a release that is not live: trashed or reserved.
    fn refusal(&self) -> Option<crate::error::AppError> {
        let message = match self {
            Self::Live => return None,
            Self::Trashed => TRASHED_VERSION_MESSAGE.to_string(),
            Self::Reserved(path) => crate::services::release_ledger::reserved_release_message(path),
        };
        Some(crate::error::AppError::Conflict(message))
    }
}

/// The rows of a release by name and version at a path other than `$3`:
/// `artifacts` rows (kind 0 live, 1 trashed) and the releases storage GC
/// recorded at a path that has no row (kind 2), most binding first.
/// `$version_match` narrows the `version` column of both.
macro_rules! release_rows_sql {
    ($version_match:literal) => {
        concat!(
            "SELECT version, CASE WHEN is_deleted THEN 1 ELSE 0 END AS kind, path FROM artifacts \
             WHERE repository_id = $1 AND LOWER(name) = LOWER($2) AND path <> $3 AND ",
            $version_match,
            " UNION ALL SELECT l.version, 2, l.path FROM released_artifact_ledger l \
             WHERE l.repository_id = $1 AND LOWER(l.name) = LOWER($2) AND l.path <> $3 \
               AND NOT EXISTS (SELECT 1 FROM artifacts a \
                               WHERE a.repository_id = l.repository_id AND a.path = l.path) \
               AND ",
            $version_match,
            " ORDER BY kind"
        )
    };
}

/// The rows of the release `(name, version)` under `identity` at a path
/// other than `path` (GHSA-2f3m-rx6c-qp6f), live first. The name is compared
/// case-insensitively.
///
/// The path-keyed checks cannot see such a row: a Composer path carries the
/// sha256, so other bytes land at another path; a Chef, CocoaPods,
/// JetBrains, Pub, Swift or VS Code path keeps the case it was published
/// with, while downloads resolve the name (and version) case-insensitively;
/// and a version spelling the client treats as the same release (`v1.0`
/// for Composer's `1.0.0`, `1.0.0+x` for Cargo's `1.0.0`) has its own path.
/// Publishing there would put a second copy of the release live beside the
/// first, or beside its tombstone, and a restore would give it two live
/// rows. A version that is not a release ([`VersionIdentity::is_release`],
/// a Composer branch) has no normalized identity: it matches only a live
/// branch row of the same spelling. One statement reads
/// both kinds, so a restore cannot slip between a live and a trashed check.
/// It also reads the releases storage GC recorded when it removed their
/// trash rows ([`VersionTaken::Reserved`]), so a deleted release stays taken
/// after GC until an admin frees it.
pub async fn version_taken_at_other_path(
    db: &sqlx::PgPool,
    repository_id: uuid::Uuid,
    (name, version, path): (&str, &str, &str),
    identity: VersionIdentity,
) -> Result<Option<VersionTaken>, sqlx::Error> {
    // Narrow in SQL where the key is a plain string function; a Composer
    // key needs its parser, so every version of the name is read.
    let sql = match identity {
        VersionIdentity::Exact => release_rows_sql!("version = $4"),
        VersionIdentity::SemverIgnoringBuild => {
            release_rows_sql!("split_part(version, '+', 1) = split_part($4, '+', 1)")
        }
        VersionIdentity::Composer => {
            release_rows_sql!("version IS NOT NULL AND $4::text IS NOT NULL")
        }
    };
    let rows: Vec<(String, i32, String)> = sqlx::query_as(sql)
        .bind(repository_id)
        .bind(name)
        .bind(path)
        .bind(version)
        .fetch_all(db)
        .await?;
    // A branch version (Composer `dev-*`, `*-dev`) is a pointer, not a
    // release: it has no normalized identity, so it matches only a row of
    // the same spelling (`key` keeps a branch's spelling) that is a branch
    // too, and only while that row is live. A trashed or reserved branch
    // never counts, as a trashed `-SNAPSHOT` does not.
    let branch = !identity.is_release(version);
    let wanted = identity.key(version);
    // Rows come most binding first, so the first match is the answer.
    Ok(rows
        .into_iter()
        .find(|(row_version, kind, _)| {
            identity.is_release(row_version) != branch
                && identity.key(row_version) == wanted
                && (!branch || *kind == 0)
        })
        .map(|(_, kind, row_path)| match kind {
            0 => VersionTaken::Live,
            1 => VersionTaken::Trashed,
            _ => VersionTaken::Reserved(row_path),
        }))
}

/// [`version_taken_at_other_path`] for a release that is not live only:
/// `Conflict` with [`TRASHED_VERSION_MESSAGE`] for a trashed row, or the
/// reserved-release message for one storage GC recorded. The caller answers
/// 409; the way out is to restore the trashed version or purge it from the
/// trash (an admin's permanent delete frees a reserved one).
pub async fn refuse_trashed_version_at_other_path(
    db: &sqlx::PgPool,
    repository_id: uuid::Uuid,
    (name, version, path): (&str, &str, &str),
    identity: VersionIdentity,
) -> crate::error::Result<()> {
    let taken = version_taken_at_other_path(db, repository_id, (name, version, path), identity)
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
    match taken.as_ref().and_then(VersionTaken::refusal) {
        Some(refusal) => Err(refusal),
        None => Ok(()),
    }
}

/// The name-and-version check of a promotion or approval copy into a
/// repository of `format` (GHSA-2f3m-rx6c-qp6f): `Conflict` when the target
/// holds the same release at another path, live or trashed, for the formats
/// whose release is a name and a version ([`VersionIdentity::of_format`]).
/// The path-keyed [`refuse_trashed_release_swap`] cannot see it, so the copy
/// would put a second copy of the release live beside the first or its
/// tombstone. Path-keyed formats, and an artifact without a version, pass.
pub async fn refuse_copy_of_version_at_other_path(
    db: &sqlx::PgPool,
    format: &crate::models::repository::RepositoryFormat,
    repository_id: uuid::Uuid,
    (name, version, path): (&str, Option<&str>, &str),
) -> crate::error::Result<()> {
    let (Some(identity), Some(version)) = (VersionIdentity::of_format(format), version) else {
        return Ok(());
    };
    let taken = version_taken_at_other_path(db, repository_id, (name, version, path), identity)
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
    if let Some(refusal) = taken.as_ref().and_then(VersionTaken::refusal) {
        return Err(refusal);
    }
    if taken == Some(VersionTaken::Live) {
        return Err(crate::error::AppError::Conflict(format!(
            "Version {version} of {name} already exists in the target repository"
        )));
    }
    Ok(())
}

/// [`version_taken_at_other_path`] for a publish handler: a live row of the
/// release gets `live_conflict()` (the format's "already exists"), a trashed
/// one the 409 of [`TRASHED_VERSION_MESSAGE`]. Call it right after the
/// handler's own duplicate check, before anything is written.
#[allow(clippy::result_large_err)]
pub async fn refuse_version_at_other_path(
    db: &sqlx::PgPool,
    repository_id: uuid::Uuid,
    release: (&str, &str, &str),
    identity: VersionIdentity,
    live_conflict: impl FnOnce() -> axum::response::Response,
) -> Result<(), axum::response::Response> {
    use axum::response::IntoResponse;
    let taken = version_taken_at_other_path(db, repository_id, release, identity)
        .await
        .map_err(db_err)?;
    if let Some(refusal) = taken.as_ref().and_then(VersionTaken::refusal) {
        return Err(refusal.into_response());
    }
    if taken == Some(VersionTaken::Live) {
        return Err(live_conflict());
    }
    Ok(())
}

/// The refusal [`refuse_trashed_version_at_other_path`] answers with.
pub const TRASHED_VERSION_MESSAGE: &str = "This version is in the trash and is immutable: \
     restore it, or purge it from the trash, before publishing it again";

/// [`cleanup_soft_deleted_artifact_checked`] for a handler that answers with
/// a [`axum::response::Response`]: a refused swap is the 409 the error maps
/// to. Call it before the object is written (GHSA-2f3m-rx6c-qp6f): on a
/// path-derived storage key the write would otherwise overwrite the trashed
/// release's bytes before the check refuses it.
#[allow(clippy::result_large_err)]
pub async fn purge_tombstone_for_republish(
    db: &sqlx::PgPool,
    format: crate::models::repository::RepositoryFormat,
    repository_id: uuid::Uuid,
    path: &str,
    new_checksum_sha256: &str,
) -> Result<(), axum::response::Response> {
    cleanup_soft_deleted_artifact_checked(db, &format, repository_id, path, new_checksum_sha256)
        .await
        .map_err(axum::response::IntoResponse::into_response)
}

/// Escape SQL `LIKE` wildcards (`%`, `_`) and the escape character (`\`) in
/// user-supplied input that will be concatenated into a `LIKE` pattern.
///
/// Use together with an `ESCAPE '\'` clause on the SQL side. Without this
/// helper, a user-supplied path component containing `%` or `_` would act
/// as a wildcard rather than a literal, leaking other artifact paths inside
/// the same repository (info disclosure / wrong-artifact serving).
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

/// `ORDER BY` for a paginated list, so a sort covers every page and not only
/// the one loaded (#5844). `sort_by` picks a column from `allowed` (API name,
/// SQL column) and `sort_order` is `asc` or `desc`; anything else is a 400, so
/// nothing from the request reaches the SQL text. `tiebreak` (the primary key)
/// keeps pages stable when sort values repeat.
pub fn list_order_by(
    allowed: &[(&str, &'static str)],
    sort_by: Option<&str>,
    sort_order: Option<&str>,
    tiebreak: &'static str,
) -> crate::error::Result<String> {
    use crate::error::AppError;
    let column = match sort_by {
        None => allowed[0].1,
        Some(name) => allowed
            .iter()
            .find(|(api, _)| *api == name)
            .map(|(_, column)| *column)
            .ok_or_else(|| {
                let names: Vec<&str> = allowed.iter().map(|(api, _)| *api).collect();
                AppError::Validation(format!("sort_by must be one of {}", names.join(", ")))
            })?,
    };
    let direction = match sort_order {
        None | Some("asc") => "ASC",
        Some("desc") => "DESC",
        Some(_) => {
            return Err(AppError::Validation(
                "sort_order must be asc or desc".to_string(),
            ))
        }
    };
    Ok(format!(
        "ORDER BY {column} {direction} NULLS LAST, {tiebreak} {direction}"
    ))
}

/// Escape a user-supplied filename from a URL path segment for safe
/// `LIKE '%/' || $n ESCAPE '\'` suffix matching. Strips a single leading
/// slash (URL extractors often hand us one) and escapes `%`, `_`, `\`.
pub fn escape_filename_for_like(file_path: &str) -> String {
    escape_like_literal(file_path.trim_start_matches('/'))
}

/// Build a 200 OK `application/json` response from a serde JSON value.
/// Centralizes the boilerplate every metadata endpoint otherwise repeats:
/// `Response::builder().status(OK).header(CONTENT_TYPE, "application/json")
/// .body(serde_json::to_string(&json).unwrap()).unwrap()`.
pub fn json_response(value: &serde_json::Value) -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(value).unwrap(),
    )
        .into_response()
}

/// Map a database error to an HTTP response.
///
/// Centralizes the boilerplate that every format handler otherwise repeats
/// after `sqlx::query!(...).fetch_*().await.map_err(...)` calls.
///
/// Every failure goes through `map_db_err` -> `AppError::Database`, which is
/// the same sanitizer the generic routes use: the client gets the stable
/// `{"code":"DATABASE_ERROR","message":"Database operation failed"}` envelope
/// and the raw sqlx/Postgres text is logged server-side only (#3623). It used
/// to be interpolated into a 500 plain-text "Database error: {e}" body, which
/// handed anonymous callers on public repositories the driver message
/// verbatim (e.g. `invalid byte sequence for encoding "UTF8": 0x00`).
///
/// A saturated sqlx pool is a transient capacity event, not a server fault, so
/// it is still shed to 503 + `Retry-After` so clients back off instead of
/// retrying into the saturation (#2083).
pub fn db_err(e: impl std::fmt::Display) -> axum::response::Response {
    error_helpers::map_db_err(e.to_string())
}

/// Whether a database error, as its rendered text, means the database could
/// not be reached or could not answer (#4750). Format handlers only hold the
/// error's `Display` (a `sqlx::Error`, or the `String` a cache or service
/// wrapped it in), so this routes it through the same
/// [`crate::error::AppError::is_db_unavailable`] the generic path uses
/// instead of keeping a second list of markers (#4765).
fn is_db_unavailable_display<E: std::fmt::Display + ?Sized>(e: &E) -> bool {
    crate::error::AppError::Database(e.to_string()).is_db_unavailable()
}

/// Whether a database error, as its rendered text, is a deadlock Postgres
/// broke by rolling the transaction back (#4989), by the same rule the
/// generic path's `DATABASE_DEADLOCK` 503 uses (#5168).
fn is_deadlock_display<E: std::fmt::Display + ?Sized>(e: &E) -> bool {
    use crate::error::DeadlockError as _;
    crate::error::AppError::Database(e.to_string()).is_deadlock()
}

/// Pick the HTTP status for a database error when the response envelope is
/// format-specific (npm/OCI/Git-LFS/etc.) and cannot go through `db_err`.
///
/// A saturated sqlx pool is transient capacity, so it must surface as 503
/// (clients back off) (#2083). So must a database that cannot be reached or
/// cannot answer: a closed pool, a lost or refused connection, a statement
/// timeout, a server shutting down. That is the same classification
/// [`crate::error::AppError::is_db_unavailable`] gives the generic path
/// (#4750), so an `npm install`, a `docker pull` or a Git LFS batch during an
/// outage sees a retryable 503 rather than a 500 (#4765). Every other DB
/// failure (a query or data error) stays 500. A deadlock Postgres broke by
/// rolling the transaction back changed nothing, so it is a retryable 503
/// too, as on the generic path (#5168, #4989). Callers keep their own
/// format-specific error body and pass this for the status argument; the
/// envelope helpers add `Retry-After` through [`with_retry_after_on_503`].
pub fn db_status<E: std::fmt::Display + ?Sized>(e: &E) -> axum::http::StatusCode {
    if is_db_unavailable_display(e) || is_deadlock_display(e) {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    } else {
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    }
}

/// The client-facing message for a database error when the response envelope
/// is format-specific (npm/OCI/Git-LFS/protobuf/…) and cannot go through
/// `db_err`.
///
/// Those sites used to interpolate the error into their own body (a
/// `format!` producing `Database error: <raw>`), which handed anonymous
/// callers on public repositories the raw sqlx/Postgres text — schema and
/// constraint names, `invalid byte sequence for encoding "UTF8": 0x00` —
/// even after #3623/#3666 sanitised `db_err` itself (#3667). This logs the
/// raw error server-side, exactly as `AppError::into_response` does for
/// `db_err`, and returns the same stable text the sanitised envelope
/// carries, so the caller keeps its own envelope and only the message
/// changes.
///
/// Pool saturation is transient capacity rather than a fault, so it gets the
/// same wording (and `WARN` level) as the `db_err` path; pair this with
/// [`db_status`] for the matching 503 (#2083). An unreachable database
/// (#4750's classification) gets its own retry wording, logged at `ERROR`,
/// matching the 503 `db_status` now picks for it (#4765).
pub fn db_err_message<E: std::fmt::Display + ?Sized>(e: &E) -> &'static str {
    let raw = e.to_string();
    if crate::error::is_pool_timeout(&raw) {
        tracing::warn!(error = %raw, code = "POOL_EXHAUSTED", "Request error");
        "Database connection pool is saturated, retry shortly"
    } else if is_db_unavailable_display(&raw) {
        tracing::error!(error = %raw, code = "DATABASE_UNAVAILABLE", "Request error");
        "Database is temporarily unavailable, retry shortly"
    } else if is_deadlock_display(&raw) {
        // Logged at error, as on the generic path: a deadlock that reaches a
        // client is still a lock-order bug.
        tracing::error!(error = %raw, code = "DATABASE_DEADLOCK", "Request error");
        "Database transaction was rolled back by a lock conflict, retry shortly"
    } else {
        tracing::error!(error = %raw, code = "DATABASE_ERROR", "Request error");
        "Database operation failed"
    }
}

/// The client-facing message for a storage-backend or filesystem failure when
/// the response envelope is format-specific (Swift `problem+json`, Git-LFS
/// `{"message": …}`, Connect `{"code","message"}`, the plain-text tuples the
/// native handlers return) and cannot go through [`crate::error::AppError`].
///
/// The storage layer's `Display` is not safe to hand a caller: the filesystem
/// backend renders the internal storage KEY and the OS error text
/// (`storage/filesystem.rs`), and the object-store backends add bucket and
/// endpoint detail. Those sites spelled the leak `Storage error: {e}` rather
/// than `Database error: {e}`, so #3667's sweep and its gate did not see them
/// (#3718). This logs the raw error server-side, exactly as
/// `AppError::into_response` does for `AppError::Storage`, and returns the
/// same stable text `AppError::user_message` gives that variant, so the
/// caller keeps its own envelope and only the message changes.
///
/// ENAMETOOLONG keeps its own wording for the same reason
/// `AppError::user_message` gives it one: an over-long path segment is a
/// client-caused condition the caller can act on, and the text names no path
/// (#1047). A store that is down or full gets `AppError`'s fixed wording for
/// that class (#5685). The STATUS is left to the call site: a route answering
/// a storage failure builds it with [`storage_err_response`], which picks
/// 503 / 507 / 500 from the same class.
pub fn storage_err_message<E: std::fmt::Display + ?Sized>(e: &E) -> &'static str {
    use crate::storage::StorageFailure;
    let raw = e.to_string();
    match StorageFailure::from_message(&raw) {
        Some(StorageFailure::Full) => {
            tracing::error!(error = %raw, code = "STORAGE_FULL", "Request error");
            crate::error::STORAGE_FULL_MESSAGE
        }
        Some(StorageFailure::Unavailable) => {
            tracing::error!(error = %raw, code = "STORAGE_UNAVAILABLE", "Request error");
            crate::error::STORAGE_UNAVAILABLE_MESSAGE
        }
        None if crate::error::is_name_too_long(&raw) => {
            tracing::warn!(error = %raw, code = "PATH_TOO_LONG", "Request error");
            "Path segment exceeds filesystem name length limit"
        }
        None => {
            tracing::error!(error = %raw, code = "STORAGE_ERROR", "Request error");
            "Storage operation failed"
        }
    }
}

/// The status a format route answers for a failed storage call (#5685): `503`
/// when the store could not be reached in time, `507` when it refused the
/// write for lack of space, else `500`. The class comes from the backend's
/// marker on the error, never from its wording (see
/// [`crate::storage::failure`]), the same rule `AppError` applies.
pub fn storage_err_status<E: std::fmt::Display + ?Sized>(e: &E) -> axum::http::StatusCode {
    use crate::storage::StorageFailure;
    use axum::http::StatusCode;
    match StorageFailure::from_message(&e.to_string()) {
        Some(StorageFailure::Full) => StatusCode::INSUFFICIENT_STORAGE,
        Some(StorageFailure::Unavailable) => StatusCode::SERVICE_UNAVAILABLE,
        None => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// The response a format route answers for a failed storage call, built in
/// the route's own envelope (#5685).
///
/// `envelope` gets the status ([`storage_err_status`]) and the fixed message
/// ([`storage_err_message`]); the raw error is only logged. A `503` gets
/// `Retry-After`, as `AppError`'s does, and a classified failure feeds the
/// storage signal on `/health` and `/readyz`, so these routes report a down
/// or full store exactly as the routes that go through `AppError::Storage`
/// (#5649, #5650) do. Before this they answered a hard-coded `500`.
pub fn storage_err_response<E: std::fmt::Display + ?Sized>(
    e: &E,
    envelope: impl FnOnce(axum::http::StatusCode, &'static str) -> axum::response::Response,
) -> axum::response::Response {
    let raw = e.to_string();
    if let Some(class) = crate::storage::StorageFailure::from_message(&raw) {
        crate::storage::failure::record_failure(class);
    }
    with_retry_after_on_503(envelope(
        storage_err_status(&raw),
        storage_err_message(&raw),
    ))
}

/// [`storage_err_response`] for the routes whose error body is plain text.
pub fn storage_err_plain<E: std::fmt::Display + ?Sized>(e: &E) -> axum::response::Response {
    use axum::response::IntoResponse;
    storage_err_response(e, |status, message| (status, message).into_response())
}

/// Log `e` and return `context` as the client-facing message, for the
/// `Failed to <verb> …: {e}` sites that name a server-side operation.
///
/// The counterpart to [`storage_err_message`] for the sites whose wording is
/// worth keeping: `Failed to sign repomd.xml`, `Failed to read staged
/// provenance`, `Failed to build tar archive`. The OPERATION is a fixed
/// internal literal and is safe to name — it is the interpolated error that
/// is not, being a `std::io::Error` (errno plus whatever path a wrapping
/// layer added), a signing-service failure (key material, decrypt detail) or
/// a `reqwest` error (the configured upstream URL). Same shape as the
/// `incus.rs` `fs_err` helper #3667 fixed, lifted here so the ~20 sites
/// #3718 sweeps across goproxy/cocoapods/rpm/composer/chef/jetbrains/swift/hex
/// and their siblings share one implementation (#3718).
///
/// Sites that already log the failure themselves with richer correlation
/// context (a `tracing::warn!` naming the upstream URL or the artifact id)
/// pass the literal straight through instead of calling this, so the error is
/// recorded once.
pub fn internal_err_message<E: std::fmt::Display + ?Sized>(
    context: &'static str,
    e: &E,
) -> &'static str {
    tracing::error!(error = %e, code = "INTERNAL_ERROR", context, "Request error");
    context
}

/// Attach `Retry-After: 1` to a 503 response (capacity shed) so clients back
/// off; no-op for any other status.
///
/// `AppError::into_response` already adds this for `db_err`-routed responses;
/// format-specific error envelopes (npm/OCI/Git-LFS/protobuf-Connect/upload)
/// build responses manually, so they wrap their output with this to stay
/// consistent when `db_status` selects 503 (#2083).
pub fn with_retry_after_on_503(mut resp: axum::response::Response) -> axum::response::Response {
    if resp.status() == axum::http::StatusCode::SERVICE_UNAVAILABLE {
        resp.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("1"),
        );
    }
    resp
}

/// Build a `/`-joined path prefix from user-supplied components, escaping
/// each component for safe `LIKE $n || '%' ESCAPE '\'` prefix matching.
/// A trailing `/` is appended. Empty input produces an empty string.
pub fn escape_path_prefix(components: &[&str]) -> String {
    let mut out = String::new();
    for c in components {
        out.push_str(&escape_like_literal(c));
        out.push('/');
    }
    out
}

/// Identity function marking a `LIKE` pattern that is DELIBERATELY bound
/// unescaped (#3557).
///
/// The two call sites fan their patterns out through `LIKE ANY($n)` and then
/// re-check every returned row exactly in Rust, so an over-broad match can
/// only over-fetch, never mis-attribute. Wrapping the pattern says that in
/// code rather than in a comment: the class gate accepts a site only when this
/// wrapper encloses THAT `format!`, so the exception cannot be pasted onto an
/// ordinary search site the way a comment marker could.
pub fn like_any_overmatch_accepted(pattern: String) -> String {
    pattern
}

pub mod error_helpers;
pub mod metadata_epoch;

#[cfg(test)]
pub(crate) mod test_db_helpers;

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
pub(crate) mod mcp_shadow_fixtures;

/// GHSA-gj2p-hv3v-g2cr: credential scope across the routes that feed the
/// promotion and security gates, handler by handler. Declared without a
/// gate on purpose: the file is one `#[cfg(test)] mod` block that carries its
/// own shard gate, and a second gate here could drift from it.
mod credential_scope_tests;

/// GHSA-gj2p-hv3v-g2cr: the same through the production router, with really
/// minted tokens and sessions.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod credential_scope_router_tests;

/// GHSA-448r-gfhx-96g2: router-level tests that an API token revokes only
/// itself unless it may manage the account's tokens.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod token_revocation_scope_tests;

/// GHSA-mfpm-mr8c-8jfc: router-level tests that a token without a write or
/// delete scope cannot change environments, warm jobs or proxy scan verdicts.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod repo_write_scope_tests;

/// GHSA-vp6w-f6jv-g8pc: router-level tests that a repository-restricted token
/// reaches only the upload sessions of its own repositories.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod upload_session_scope_tests;

/// GHSA-34wp-89ww-mq7v: router-level tests that the remote-instance relay sends
/// nothing outside its path allow-list.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod relay_path_tests;

/// GHSA-9g9h-4hm3-qrq5: router-level tests that an image build's push
/// credential keeps the restriction of the credential that started it.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod image_build_credential_tests;

/// GHSA-232w-gqv5-g79g: router-level tests that a download ticket ends with
/// the credential that minted it.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod ticket_credential_tests;

/// GHSA-v8qm-gcx3-v24j: router-level tests that an open event stream follows
/// the state of the credential that opened it.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod event_stream_credential_tests;

/// GHSA-vjh7-jmh2-45xr: router-level tests that a registry-login JWT cannot mint
/// an API token.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod exchanged_jwt_mint_tests;

/// GHSA-6xq2-hhr6-v5wg: a password change also ends the logins, rotations and
/// second-factor tickets that are in flight.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod login_reset_fence_tests;

/// GHSA-2f3m-rx6c-qp6f: tests that a name-and-version release is one
/// release however the client spells the name or the version.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod trashed_release_identity_tests;

/// An upload to a second spelling of a published path must not reach the
/// published object.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod upload_path_alias_tests;

/// #4559: router-level tests for tokens scoped to a virtual repository.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod virtual_token_scope_tests;

/// GHSA-hm87-38mh-69vr: router-level tests that a virtual applies each Remote
/// member's own curation rules on npm, Cargo, OCI, Maven, NuGet and VS Code.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod virtual_member_curation_tests;

/// #4690: router-level tests that a virtual's REST listings explain an empty
/// result to a caller granted the virtual but none of its members.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod virtual_members_notice_tests;

/// #4498: router-level tests that an unreadable repository answers exactly
/// like a missing one on the REST read endpoints.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod repo_read_existence_tests;

/// Router-level tests that a signing key the caller may not see answers
/// exactly like a missing one, and that the key list leaves it out.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod signing_key_visibility_tests;

/// GHSA-cq62-w9h8-9q63: router-level tests that a token with neither
/// `read:artifacts` nor `write:artifacts` reads only what an anonymous caller
/// reads.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod read_scope_ceiling_tests;

/// Router-level tests that stored HTML, SVG, XML and JavaScript are sandboxed
/// and never rendered or loaded as active content in the instance origin.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod active_content_headers_tests;

/// Router-level tests that an unreadable artifact, repository or catalog row
/// answers exactly like a missing one on the by-id routes that told them apart.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod artifact_existence_tests;

/// #4570: router-level tests that a Git LFS batch download action can be
/// followed on a private repository.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod gitlfs_download_auth_tests;

/// #4506: router-level tests that origin policies gate proxy-cache-only
/// content of Remote repositories.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod proxy_origin_policy_tests;

pub mod admin;
pub mod admin_config;
pub mod admin_security;
pub mod age_gate;
pub mod agent_plugins;
pub mod alpine;
pub mod analytics;
pub mod ansible;
pub mod approval;
pub mod artifact_labels;
pub mod artifact_presence;
pub mod artifacts;
pub mod attestations;
pub mod auth;
pub mod banners;
pub mod bazel;
pub mod builds;
pub mod bundles;
pub mod cache_headers;
pub mod cargo;
pub mod chef;
pub mod ci_auth;
pub mod ci_auth_admin;
pub mod cocoapods;
pub mod composer;
pub mod composer_upstream_search;
pub mod conan;
pub mod conda;
pub mod conda_warm;
pub mod cran;
pub mod curation;
pub mod debian;
pub mod dependency_track;
pub mod device;
pub mod download_holds;
pub mod email_subscriptions;
pub mod environments;
pub mod events;
pub mod general;
pub mod generic_query_forwarding;
pub(crate) mod generic_route_gate;
pub mod gitlfs;
pub mod goproxy;
pub mod groups;
pub mod health;
pub mod helm;
pub mod hex;
pub mod huggingface;
pub mod image_builds;
pub mod incus;
pub mod jetbrains;
pub mod last_promotion;
pub mod lifecycle;
pub mod maven;
pub mod maven_proxy;
pub mod mcp;
pub mod mcp_capabilities;
pub mod mcp_edges;
pub mod mcp_health;
pub mod mcp_namespace_proofs;
pub mod mcp_remote;
pub mod mcp_virtual;
pub mod mcp_write;
pub mod migration;
pub mod monitoring;
pub mod npm;
pub mod nuget;
pub mod oci_blob_redirect;
pub mod oci_digest;
pub mod oci_v2;
pub mod package_analysis;
pub mod packages;
pub mod pacman;
pub mod peer;
pub mod peer_instance_labels;
pub mod peers;
pub mod permissions;
pub mod plugins;
pub mod profile;
pub mod projects;
pub mod promotion;
pub mod promotion_rules;
pub mod protobuf;
pub mod protobuf_bsr;
pub mod protobuf_federation;
pub mod protobuf_wire;
pub mod proxy_cache_cap;
pub mod proxy_helpers;
pub(crate) mod proxy_scan_archive;
pub(crate) mod proxy_scan_inflight;
pub mod pub_registry;
pub(crate) mod publish_lock;
pub mod publish_quota;
pub mod puppet;
pub mod pypi;
pub mod quality_gates;
pub mod quarantine;
pub mod remote_instances;
pub mod repo_tokens;
pub mod repositories;
pub mod repository_labels;
pub mod rpm;
pub mod rubygems;
pub mod sbom;
pub mod sbt;
pub mod search;
pub mod security;
pub mod service_accounts;
pub mod signing;
pub mod smtp;
pub mod sso;
pub mod sso_admin;
pub mod sso_binding;
pub mod storage_gc;
pub mod storage_integrity;
pub mod swift;
pub mod sync_policies;
pub mod system_config;
pub mod telemetry;
pub mod terraform;
pub mod totp;
pub mod transfer;
mod transfer_encoding;
pub mod trash;
pub mod tree;
pub mod upload;
pub mod upload_body;
pub mod users;
pub mod vscode;
pub mod wasm_proxy;
pub mod webhooks;

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // result_large_err threshold anchor (#3551)
    // -----------------------------------------------------------------------

    /// `.clippy.toml` sets `large-error-threshold = 129` so that the axum
    /// `Result<T, Response>` idiom used by every handler in this module does
    /// not trip `clippy::result_large_err`. That number is derived from the
    /// size of one concrete type, and nothing in the lint configuration can
    /// notice when the type outgrows it: the symptom is instead hundreds of
    /// clippy errors across hundreds of unchanged functions, attributed to
    /// whichever pull request happens to reach CI first. That is exactly how
    /// #3551 presented.
    ///
    /// This is the assertion that fires first, by name, with the two numbers
    /// side by side. If it fails, an axum or compiler upgrade has changed the
    /// layout of `Response`: raise `large-error-threshold` to the new size
    /// plus one in the same pull request that takes the upgrade, and record
    /// why in the CHANGELOG. Do not silence it with an `allow`.
    #[test]
    fn response_fits_under_the_result_large_err_threshold() {
        const LARGE_ERROR_THRESHOLD: usize = 129; // must match .clippy.toml
        let actual = std::mem::size_of::<axum::response::Response>();
        assert!(
            actual < LARGE_ERROR_THRESHOLD,
            "size_of::<axum::response::Response>() is {actual} bytes, which is \
             not below the large-error-threshold of {LARGE_ERROR_THRESHOLD} in \
             .clippy.toml. Every `Result<_, Response>` in backend/src/api/handlers \
             is about to fail clippy::result_large_err. See #3551."
        );
    }

    #[test]
    fn list_order_by_takes_only_allowlisted_columns_5844() {
        const COLS: &[(&str, &str)] = &[("name", "g.name"), ("created_at", "g.created_at")];
        assert_eq!(
            list_order_by(COLS, None, None, "g.id").unwrap(),
            "ORDER BY g.name ASC NULLS LAST, g.id ASC"
        );
        assert_eq!(
            list_order_by(COLS, Some("created_at"), Some("desc"), "g.id").unwrap(),
            "ORDER BY g.created_at DESC NULLS LAST, g.id DESC"
        );
        for (sort_by, sort_order) in [
            (Some("g.name"), None),
            (Some("name; DROP TABLE groups"), None),
            (Some(""), None),
            (Some("name"), Some("DESC")),
            (Some("name"), Some("asc, id")),
        ] {
            let err = list_order_by(COLS, sort_by, sort_order, "g.id").unwrap_err();
            assert!(
                matches!(err, crate::error::AppError::Validation(_)),
                "{sort_by:?} {sort_order:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // escape_like_literal — SQL LIKE wildcard escape for user-supplied input
    // -----------------------------------------------------------------------

    #[test]
    fn test_escape_like_literal_passes_safe_chars_through() {
        assert_eq!(escape_like_literal("foo-1.0.0.tgz"), "foo-1.0.0.tgz");
        assert_eq!(escape_like_literal(""), "");
        assert_eq!(escape_like_literal("@types/mdurl"), "@types/mdurl");
    }

    #[test]
    fn test_escape_like_literal_escapes_percent() {
        // SECURITY: a `%` from user input must not act as a LIKE wildcard.
        assert_eq!(escape_like_literal("%"), r"\%");
        assert_eq!(escape_like_literal("%.gem"), r"\%.gem");
        assert_eq!(escape_like_literal("foo%bar%baz"), r"foo\%bar\%baz");
    }

    #[test]
    fn test_escape_like_literal_escapes_underscore() {
        // SECURITY: a `_` from user input must not act as a LIKE single-char wildcard.
        assert_eq!(escape_like_literal("_"), r"\_");
        assert_eq!(escape_like_literal("foo_bar"), r"foo\_bar");
    }

    #[test]
    fn test_escape_like_literal_escapes_backslash() {
        // SECURITY: a `\` must be escaped so it doesn't itself act as the LIKE
        // escape character (we use `ESCAPE '\'` on the SQL side).
        assert_eq!(escape_like_literal(r"\"), r"\\");
        assert_eq!(escape_like_literal(r"foo\bar"), r"foo\\bar");
    }

    #[test]
    fn test_escape_like_literal_combined_payload() {
        // Adversarial filename mixing all special chars.
        assert_eq!(escape_like_literal(r"%_\evil"), r"\%\_\\evil");
    }

    // -----------------------------------------------------------------------
    // escape_filename_for_like — strip leading slash + escape
    // -----------------------------------------------------------------------

    #[test]
    fn test_escape_filename_strips_leading_slash() {
        assert_eq!(escape_filename_for_like("/foo.tgz"), "foo.tgz");
        assert_eq!(escape_filename_for_like("//foo.tgz"), "foo.tgz");
        assert_eq!(escape_filename_for_like("foo.tgz"), "foo.tgz");
        assert_eq!(escape_filename_for_like(""), "");
    }

    #[test]
    fn test_escape_filename_escapes_wildcards() {
        // SECURITY: a `%` or `_` in a download URL filename must not
        // broaden the LIKE match to other artifacts in the repository.
        assert_eq!(escape_filename_for_like("/%.whl"), r"\%.whl");
        assert_eq!(escape_filename_for_like("foo_bar.gem"), r"foo\_bar.gem");
        assert_eq!(escape_filename_for_like(r"/%_\evil"), r"\%\_\\evil");
    }

    #[test]
    fn test_escape_filename_preserves_internal_slashes() {
        // `/` is not a LIKE special char; internal path separators in
        // a filename are matched literally.
        assert_eq!(
            escape_filename_for_like("/v3/files/foo-1.0.0.tar.gz"),
            "v3/files/foo-1.0.0.tar.gz"
        );
    }

    // -----------------------------------------------------------------------
    // escape_path_prefix — multi-component path prefix
    // -----------------------------------------------------------------------

    #[test]
    fn test_escape_path_prefix_two_components() {
        assert_eq!(
            escape_path_prefix(&["bert-base", "main"]),
            "bert-base/main/"
        );
    }

    #[test]
    fn test_escape_path_prefix_three_components() {
        // SECURITY: alpine paths use `branch/repository/arch/` from URL;
        // `_` in `x86_64` must be escaped so it's matched literally.
        assert_eq!(
            escape_path_prefix(&["v3.18", "main", "x86_64"]),
            r"v3.18/main/x86\_64/"
        );
    }

    #[test]
    fn test_escape_path_prefix_escapes_each_component() {
        // SECURITY: every component is escaped independently before the
        // separator is emitted, so a `/` in user input would be a literal
        // (which is fine; `/` isn't a LIKE wildcard) but `%` and `_`
        // become escaped in place.
        assert_eq!(escape_path_prefix(&["%", "_evil"]), r"\%/\_evil/");
    }

    #[test]
    fn test_escape_path_prefix_empty_inputs() {
        assert_eq!(escape_path_prefix(&[]), "");
        assert_eq!(escape_path_prefix(&[""]), "/");
    }

    // -----------------------------------------------------------------------
    // db_err — sqlx error → 500 plain-text response
    // -----------------------------------------------------------------------

    #[test]
    fn test_db_err_returns_500() {
        // A query error, not an outage: an unreachable database is a 503
        // since #4756.
        let resp = db_err("error returned from database: relation \"t\" does not exist");
        assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn test_db_err_pool_timeout_returns_503() {
        // A stringified sqlx pool timeout must shed to 503 (transient capacity),
        // not 500, so format-handler clients back off under saturation (#2083).
        let resp = db_err(sqlx::Error::PoolTimedOut.to_string());
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn test_db_status_sheds_pool_timeout_and_outage_only() {
        // Format-specific envelopes (npm/OCI/Git-LFS/etc.) keep their body and
        // pass db_status for the status: 503 on pool timeout (#2083) or an
        // unreachable database (#4765), 500 for a query or data error.
        assert_eq!(
            db_status(&sqlx::Error::PoolTimedOut.to_string()),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        for outage in [
            sqlx::Error::PoolClosed.to_string(),
            sqlx::Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "Connection refused (os error 111)",
            ))
            .to_string(),
            "error returned from database: canceling statement due to statement timeout"
                .to_string(),
        ] {
            assert_eq!(
                db_status(&outage),
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "{outage}"
            );
            assert_eq!(
                db_err_message(&outage),
                "Database is temporarily unavailable, retry shortly",
                "{outage}"
            );
        }
        for fault in [
            sqlx::Error::RowNotFound.to_string(),
            "error returned from database: relation \"t\" does not exist".to_string(),
            r#"error returned from database: invalid byte sequence for encoding "UTF8": 0x00"#
                .to_string(),
        ] {
            assert_eq!(
                db_status(&fault),
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "{fault}"
            );
            assert_eq!(db_err_message(&fault), "Database operation failed");
        }
    }

    /// #4989: a deadlock on a format route with its own envelope is the
    /// generic path's retryable 503 (#5168), with the same wording, not a 500.
    #[test]
    fn test_db_status_and_message_treat_a_deadlock_as_retryable_4989() {
        let deadlock = "error returned from database: deadlock detected".to_string();
        assert_eq!(
            db_status(&deadlock),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            db_err_message(&deadlock),
            "Database transaction was rolled back by a lock conflict, retry shortly"
        );
        assert!(!db_err_message(&deadlock).contains("deadlock detected"));
    }

    #[test]
    fn test_with_retry_after_on_503_adds_header_only_for_503() {
        use axum::response::IntoResponse;
        let r503 = with_retry_after_on_503(
            (axum::http::StatusCode::SERVICE_UNAVAILABLE, "x").into_response(),
        );
        assert_eq!(
            r503.headers().get(axum::http::header::RETRY_AFTER).unwrap(),
            "1"
        );
        let r500 = with_retry_after_on_503(
            (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "x").into_response(),
        );
        assert!(r500
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .is_none());
    }

    #[test]
    fn test_db_err_accepts_string() {
        let resp = db_err(String::from("query failed"));
        assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn test_db_err_accepts_anyhow_like_error() {
        // Anything that implements Display works.
        let err = std::io::Error::other("io failure");
        let resp = db_err(err);
        assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn test_db_err_body_is_sanitized_envelope() {
        // The body is the same envelope `AppError::Database` emits on the
        // generic routes -- no driver text (#3623).
        let resp = db_err("disk full");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "DATABASE_ERROR");
        assert_eq!(json["message"], "Database operation failed");
        assert!(!String::from_utf8_lossy(&body).contains("disk full"));
    }

    #[tokio::test]
    async fn test_db_err_does_not_leak_raw_postgres_text() {
        // SECURITY (#3623): `db_err` is reached by unauthenticated callers on
        // public repositories (rpm, ansible, hex, debian, ...). A raw driver
        // message -- here the encoding error a NUL byte in a client-supplied
        // string produces -- must never reach the response body.
        let raw =
            r#"error returned from database: invalid byte sequence for encoding "UTF8": 0x00"#;
        let resp = db_err(raw);
        assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("invalid byte sequence"),
            "db_err leaked the driver message: {text}"
        );
        assert!(
            !text.contains("UTF8"),
            "db_err leaked the encoding name: {text}"
        );
        assert!(
            text.contains("DATABASE_ERROR"),
            "unexpected envelope: {text}"
        );
    }

    #[tokio::test]
    async fn test_db_err_pool_timeout_body_matches_generic_path() {
        // The 503 shed keeps its own user-facing message and Retry-After, and
        // still carries no driver text.
        let resp = db_err(sqlx::Error::PoolTimedOut.to_string());
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(axum::http::header::RETRY_AFTER).unwrap(),
            "1"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "POOL_EXHAUSTED");
        assert_eq!(
            json["message"],
            "Database connection pool is saturated, retry shortly"
        );
    }

    // -----------------------------------------------------------------------
    // db_err_message — stable body text for format-specific envelopes (#3667)
    // -----------------------------------------------------------------------

    #[test]
    fn test_db_err_message_matches_the_db_err_envelope_text_3667() {
        // The 39 handler-local sites keep their own envelope, so the only
        // thing that makes their body match the sanitised `db_err` one is
        // this text. Pin it to the same string `AppError::user_message`
        // returns for `Database`.
        assert_eq!(db_err_message("disk full"), "Database operation failed");
    }

    #[test]
    fn test_db_err_message_does_not_leak_raw_postgres_text_3667() {
        // SECURITY (#3667): the message is `&'static str`, so no driver text
        // can reach a caller's body by construction. Assert the behaviour
        // rather than the type, since a future edit could return `String`.
        let raw =
            r#"error returned from database: invalid byte sequence for encoding "UTF8": 0x00"#;
        let message = db_err_message(raw);
        assert!(
            !message.contains("invalid byte sequence") && !message.contains("UTF8"),
            "db_err_message leaked the driver message: {message}"
        );
    }

    #[test]
    fn test_db_err_message_pool_timeout_matches_generic_path_3667() {
        // A saturated pool is transient capacity, and `db_status` sheds it to
        // 503; the body must say the same thing the generic 503 says so the
        // two paths stay indistinguishable to a client (#2083).
        let timeout = sqlx::Error::PoolTimedOut.to_string();
        assert_eq!(
            db_err_message(&timeout),
            "Database connection pool is saturated, retry shortly"
        );
        assert_eq!(
            db_status(&timeout),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn test_db_err_message_accepts_a_sqlx_error_by_reference_3667() {
        // Call sites pass `&e` straight out of a `map_err` closure, where `e`
        // is a `sqlx::Error`; a `?Sized` bound also lets them pass a `&str`.
        let e = sqlx::Error::RowNotFound;
        assert_eq!(db_err_message(&e), "Database operation failed");
    }

    // -----------------------------------------------------------------------
    // storage_err_message / internal_err_message — the #3718 wordings
    // -----------------------------------------------------------------------

    #[test]
    fn test_storage_err_message_does_not_leak_the_storage_key_or_path_3718() {
        // SECURITY (#3718): `storage/filesystem.rs` renders the internal
        // storage key AND the OS error into its Display, and 35 handler sites
        // put that straight into a `Storage error: {e}` body. The message is
        // `&'static str`, so nothing can reach a caller by construction;
        // assert the behaviour rather than the type, since a future edit
        // could return `String`.
        let raw = "Failed to read /srv/artifact-keeper/data/go/github.com/x/@v/v1.0.0.zip: \
                   Permission denied (os error 13)";
        let message = storage_err_message(raw);
        assert!(
            !message.contains("/srv/artifact-keeper")
                && !message.contains("os error")
                && !message.contains("@v"),
            "storage_err_message leaked the storage key or path: {message}"
        );
        assert_eq!(message, "Storage operation failed");
    }

    #[tokio::test]
    async fn test_storage_err_message_matches_the_apperror_storage_body_3718() {
        // The swept sites keep their own envelope, so the only thing that
        // makes their body match a sanitised `AppError::Storage` one is this
        // text. Pin them together through the response `AppError` actually
        // renders, since `user_message` is private to `crate::error`.
        use axum::response::IntoResponse;
        let response = crate::error::AppError::Storage(
            "Failed to read /srv/artifact-keeper/data/x: Permission denied (os error 13)".into(),
        )
        .into_response();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(json["message"], storage_err_message("disk full"));
    }

    #[test]
    fn test_storage_err_message_keeps_the_name_too_long_wording_3718() {
        // ENAMETOOLONG is a client-caused condition the caller can act on and
        // the text names no path, so it keeps the wording `AppError` gives it
        // (#1047). The STATUS is the call site's; #3718 changes text only.
        let e = "storage put failed: File name too long (os error 36)";
        assert_eq!(
            storage_err_message(e),
            "Path segment exceeds filesystem name length limit"
        );
    }

    #[test]
    fn test_internal_err_message_returns_the_operation_without_the_error_3718() {
        // The operation is a fixed internal literal and is safe to name; the
        // error behind it (errno, signing-key material, a reqwest error
        // carrying the configured upstream URL) is not.
        let raw = "error sending request for url (https://sum.golang.org/lookup/x): \
                   connection refused (os error 111)";
        let message = internal_err_message("Failed to reach checksum database", raw);
        assert_eq!(message, "Failed to reach checksum database");
        assert!(
            !message.contains("sum.golang.org") && !message.contains("os error"),
            "internal_err_message leaked the underlying error: {message}"
        );
    }

    #[test]
    fn test_internal_err_message_accepts_an_error_by_reference_3718() {
        // Call sites pass `&e` straight out of a `map_err` closure; the
        // `?Sized` bound also lets them pass a `&str`.
        let e = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert_eq!(
            internal_err_message("Failed to read staged provenance", &e),
            "Failed to read staged provenance"
        );
    }

    // -----------------------------------------------------------------------
    // json_response — serde_json::Value → 200 JSON response
    // -----------------------------------------------------------------------

    #[test]
    fn test_json_response_status_ok() {
        let v = serde_json::json!({"hello": "world"});
        let resp = json_response(&v);
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[test]
    fn test_json_response_sets_content_type_application_json() {
        let v = serde_json::json!({"x": 1});
        let resp = json_response(&v);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap(),
            "application/json"
        );
    }

    #[tokio::test]
    async fn test_json_response_body_serializes_value() {
        let v = serde_json::json!({"name": "foo", "version": "1.0.0"});
        let resp = json_response(&v);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["name"], "foo");
        assert_eq!(parsed["version"], "1.0.0");
    }

    #[tokio::test]
    async fn test_json_response_array_value() {
        let v = serde_json::json!([1, 2, 3]);
        let resp = json_response(&v);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed[0], 1);
        assert_eq!(parsed[1], 2);
        assert_eq!(parsed[2], 3);
    }

    #[tokio::test]
    async fn test_json_response_null_value() {
        let v = serde_json::Value::Null;
        let resp = json_response(&v);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body, "null".as_bytes());
    }

    // -----------------------------------------------------------------------
    // cleanup_soft_deleted_artifact_checked — release-immutability swap guard
    //
    // DB-backed; no-ops cleanly when DATABASE_URL is unset (CI seeds Postgres
    // before `cargo llvm-cov --lib`). Validates that a DELETE + re-upload of
    // DIFFERENT bytes to a structurally-immutable coordinate is rejected with
    // a 409, while identical-bytes republish, mutable paths, and the
    // no-tombstone case all proceed.
    // -----------------------------------------------------------------------

    use crate::models::repository::RepositoryFormat;

    /// Create a hosted repo of the given `format` (a `repository_format` enum
    /// literal such as `'maven'`). Returns its id.
    async fn make_repo(pool: &sqlx::PgPool, format: &str) -> uuid::Uuid {
        let id = uuid::Uuid::new_v4();
        let key = format!("immut-test-{}", id);
        let dir = std::env::temp_dir().join(&key);
        let sql = format!(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'local'::repository_type, '{}'::repository_format)",
            format
        );
        sqlx::query(sqlx::AssertSqlSafe(&*sql))
            .bind(id)
            .bind(&key)
            .bind(&key)
            .bind(&*dir.to_string_lossy())
            .execute(pool)
            .await
            .expect("create test repo");
        id
    }

    /// Insert a SOFT-DELETED (tombstoned) artifact row at `(repo, path)` with
    /// the given sha256 — simulating a prior publish that was then DELETEd.
    async fn insert_tombstone(pool: &sqlx::PgPool, repo: uuid::Uuid, path: &str, sha: &str) {
        sqlx::query(
            "INSERT INTO artifacts \
             (repository_id, path, name, version, size_bytes, checksum_sha256, \
              content_type, storage_key, is_deleted) \
             VALUES ($1, $2, $3, '1.0.0', 1, $4, 'application/octet-stream', $5, true)",
        )
        .bind(repo)
        .bind(path)
        .bind(path)
        .bind(sha)
        .bind(format!("sk/{}", sha))
        .execute(pool)
        .await
        .expect("insert tombstone");
    }

    /// The checksum the release ledger holds for `path`, if any.
    async fn ledger_entry(pool: &sqlx::PgPool, repo: uuid::Uuid, path: &str) -> Option<String> {
        sqlx::query_scalar(
            "SELECT checksum_sha256 FROM released_artifact_ledger \
             WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo)
        .bind(path)
        .fetch_optional(pool)
        .await
        .expect("ledger entry")
    }

    /// GHSA-2f3m-rx6c-qp6f: each helper that purges the trash row for a
    /// republish leaves the release recorded, so the publish may still fail
    /// without freeing the version. The original bytes pass again; others do
    /// not, and purge nothing.
    #[tokio::test]
    async fn a_republish_purge_records_the_release() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let repo = make_repo(&pool, "helm").await;
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let mut seen = Vec::new();
        for path in ["checked/1.0.0", "tombstone/1.0.0", "unique/1.0.0"] {
            insert_tombstone(&pool, repo, path, &a).await;
            let mut accepted = Vec::new();
            for sha in [&b, &a, &b, &a] {
                let ok = match path {
                    "checked/1.0.0" => cleanup_soft_deleted_artifact_checked(
                        &pool,
                        &RepositoryFormat::Helm,
                        repo,
                        path,
                        sha,
                    )
                    .await
                    .is_ok(),
                    "tombstone/1.0.0" => purge_tombstone_for_republish(
                        &pool,
                        RepositoryFormat::Helm,
                        repo,
                        path,
                        sha,
                    )
                    .await
                    .is_ok(),
                    _ => proxy_helpers::ensure_unique_artifact_path(
                        &pool,
                        RepositoryFormat::Helm,
                        repo,
                        path,
                        sha,
                        "exists",
                    )
                    .await
                    .is_ok(),
                };
                accepted.push(ok);
            }
            let rows: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM artifacts WHERE repository_id = $1 AND path = $2",
            )
            .bind(repo)
            .bind(path)
            .fetch_one(&pool)
            .await
            .expect("count");
            seen.push((path, accepted, rows, ledger_entry(&pool, repo, path).await));
        }
        cleanup_repo(&pool, repo).await;
        for (path, accepted, rows, entry) in seen {
            assert_eq!(accepted, [false, true, false, true], "{path}: B, A, B, A");
            assert_eq!(rows, 0, "{path}: the trash row is purged");
            assert_eq!(entry.as_deref(), Some(a.as_str()), "{path}: recorded");
        }
    }

    /// GHSA-2f3m-rx6c-qp6f: when the release cannot be recorded, the trash row
    /// stays and the publish fails.
    #[tokio::test]
    async fn a_purge_that_cannot_be_recorded_fails_the_publish() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = make_repo(&pool, "helm").await;
        let a = "a".repeat(64);
        let path = format!("fault-{repo}/1.0.0");
        insert_tombstone(&pool, repo, &path, &a).await;
        let fault =
            tdh::install_write_fault(&pool, "released_artifact_ledger", "path", &path).await;
        let refused =
            cleanup_soft_deleted_artifact_checked(&pool, &RepositoryFormat::Helm, repo, &path, &a)
                .await;
        fault.remove().await;
        let kept: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted",
        )
        .bind(repo)
        .bind(&path)
        .fetch_one(&pool)
        .await
        .expect("count");
        cleanup_repo(&pool, repo).await;
        assert!(refused.is_err(), "the error reaches the publish");
        assert_eq!(kept, 1, "the trash row is kept");
    }

    /// The last release removed from a path is the one the ledger holds.
    #[tokio::test]
    async fn the_ledger_holds_the_last_release_of_a_path() {
        use crate::services::release_ledger::{record_reclaimed, reserved_checksum, ReclaimedRow};
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let repo = make_repo(&pool, "generic").await;
        let mut conn = pool.acquire().await.expect("connection");
        for sha in ["a".repeat(64), "b".repeat(64)] {
            let row = ReclaimedRow {
                repository_id: repo,
                path: "p/1.0.0".into(),
                name: "p".into(),
                version: Some("1.0.0".into()),
                checksum_sha256: sha,
                format: RepositoryFormat::Generic,
            };
            record_reclaimed(&mut conn, &[row]).await.expect("record");
        }
        drop(conn);
        let held = reserved_checksum(&pool, repo, "p/1.0.0")
            .await
            .expect("read");
        cleanup_repo(&pool, repo).await;
        assert_eq!(held, Some("b".repeat(64)));
    }

    /// #5675: purging a tombstone whose key differs from the new row's
    /// journals the old key as a storage GC candidate; the same key (or no
    /// tombstone) journals nothing.
    #[tokio::test]
    async fn reclaiming_cleanup_journals_the_replaced_key_5675() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let repo = make_repo(&pool, "generic").await;
        let sha = "c".repeat(64);
        let flat = format!("sk/{sha}");
        let location = crate::storage::StorageLocation {
            backend: "s3".into(),
            path: String::new(),
        };
        let journaled = |key: String| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM oci_gc_candidates \
                     WHERE storage_key = $1 AND storage_backend = 's3' AND source_repository_id = $2",
                )
                .bind(key)
                .bind(repo)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let tombstones = |path: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM artifacts WHERE repository_id = $1 AND path = $2",
                )
                .bind(repo)
                .bind(path)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        // Same key: purged, nothing journaled.
        insert_tombstone(&pool, repo, "lfs/same", &sha).await;
        cleanup_soft_deleted_artifact_reclaiming(&pool, repo, &location, "lfs/same", &flat)
            .await
            .expect("cleanup");
        assert_eq!(tombstones("lfs/same").await, 0);
        assert_eq!(journaled(flat.clone()).await, 0);
        // Another key: purged and the old key journaled.
        insert_tombstone(&pool, repo, "lfs/moved", &sha).await;
        let scoped = format!("lfs/{repo}/{sha}");
        cleanup_soft_deleted_artifact_reclaiming(&pool, repo, &location, "lfs/moved", &scoped)
            .await
            .expect("cleanup");
        assert_eq!(tombstones("lfs/moved").await, 0);
        assert_eq!(journaled(flat.clone()).await, 1);
        assert_eq!(journaled(scoped).await, 0);
        let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE source_repository_id = $1")
            .bind(repo)
            .execute(&pool)
            .await;
        cleanup_repo(&pool, repo).await;
    }

    async fn cleanup_repo(pool: &sqlx::PgPool, repo: uuid::Uuid) {
        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(repo)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn checked_cleanup_blocks_immutable_swap_different_bytes() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let repo = make_repo(&pool, "maven").await;
        let path = "com/x/app/1.0.0/app-1.0.0.jar"; // classifier: immutable
        insert_tombstone(
            &pool,
            repo,
            path,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .await;

        // Re-upload DIFFERENT bytes -> must be rejected (the exploit, blocked).
        let res = cleanup_soft_deleted_artifact_checked(
            &pool,
            &RepositoryFormat::Maven,
            repo,
            path,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .await;
        assert!(
            matches!(res, Err(crate::error::AppError::Conflict(_))),
            "delete + re-upload of different bytes to an immutable Maven coordinate must 409",
        );
        // Tombstone must still be present (purge refused).
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(repo)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 1, "immutable tombstone must not be purged");

        cleanup_repo(&pool, repo).await;
    }

    /// GHSA-2f3m-rx6c-qp6f: the hosted cargo and npm layouts carry no
    /// `crates/` or `/-/` segment; a trashed release there is still guarded.
    #[tokio::test]
    async fn checked_cleanup_blocks_hosted_layout_swap() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        for (format, literal, path) in [
            (
                RepositoryFormat::Cargo,
                "cargo",
                "serde/1.0.0/serde-1.0.0.crate",
            ),
            (
                RepositoryFormat::Npm,
                "npm",
                "left-pad/1.3.0/left-pad-1.3.0.tgz",
            ),
        ] {
            let repo = make_repo(&pool, literal).await;
            insert_tombstone(&pool, repo, path, &"a".repeat(64)).await;
            let res =
                cleanup_soft_deleted_artifact_checked(&pool, &format, repo, path, &"b".repeat(64))
                    .await;
            let remaining: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                    .bind(repo)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            cleanup_repo(&pool, repo).await;
            assert!(
                matches!(res, Err(crate::error::AppError::Conflict(_))),
                "{literal}: {res:?}"
            );
            assert_eq!(remaining, 1, "{literal}: tombstone kept");
        }
    }

    #[tokio::test]
    async fn checked_cleanup_allows_identical_bytes_republish() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let repo = make_repo(&pool, "maven").await;
        let path = "com/x/app/1.0.0/app-1.0.0.jar";
        insert_tombstone(
            &pool,
            repo,
            path,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .await;

        // Re-upload IDENTICAL bytes -> allowed (idempotent republish).
        let res = cleanup_soft_deleted_artifact_checked(
            &pool,
            &RepositoryFormat::Maven,
            repo,
            path,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // same sha, case-insensitive
        )
        .await;
        assert!(res.is_ok(), "identical-bytes republish must be allowed");
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(repo)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            remaining, 0,
            "tombstone purged for identical-bytes republish"
        );

        cleanup_repo(&pool, repo).await;
    }

    #[tokio::test]
    async fn github_shaped_generic_tombstone_allows_replacement() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let repo = make_repo(&pool, "generic").await;
        let path = "myorg/myapp/releases/download/v1/app.tar.gz";
        insert_tombstone(&pool, repo, path, &"a".repeat(64)).await;
        // No version was assigned: generic behaviour must remain unchanged.
        sqlx::query("UPDATE artifacts SET version = NULL WHERE repository_id = $1")
            .bind(repo)
            .execute(&pool)
            .await
            .unwrap();
        cleanup_soft_deleted_artifact_checked(
            &pool,
            &RepositoryFormat::Generic,
            repo,
            path,
            &"b".repeat(64),
        )
        .await
        .unwrap();
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(repo)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 0);
        cleanup_repo(&pool, repo).await;
    }

    #[tokio::test]
    async fn checked_cleanup_allows_mutable_path_swap() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let repo = make_repo(&pool, "maven").await;
        let path = "com/x/app/maven-metadata.xml"; // classifier: mutable
        insert_tombstone(
            &pool,
            repo,
            path,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .await;

        // Mutable coordinate: re-upload of different bytes proceeds (purge).
        let res = cleanup_soft_deleted_artifact_checked(
            &pool,
            &RepositoryFormat::Maven,
            repo,
            path,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .await;
        assert!(
            res.is_ok(),
            "mutable maven-metadata.xml swap must be allowed"
        );
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(repo)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 0, "mutable tombstone purged as before");

        cleanup_repo(&pool, repo).await;
    }

    #[tokio::test]
    async fn checked_cleanup_allows_nonunique_snapshot_redeploy_different_bytes() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let repo = make_repo(&pool, "maven").await;
        // Non-unique SNAPSHOT artifact: redeployed in place per Maven semantics.
        let path = "com/x/app/1.0.0-SNAPSHOT/app-1.0.0-SNAPSHOT.jar";
        insert_tombstone(
            &pool,
            repo,
            path,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .await;

        // Redeploy with DIFFERENT bytes -> allowed (SNAPSHOTs are mutable).
        let res = cleanup_soft_deleted_artifact_checked(
            &pool,
            &RepositoryFormat::Maven,
            repo,
            path,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .await;
        assert!(
            res.is_ok(),
            "non-unique SNAPSHOT redeploy over a tombstone must be allowed, got {res:?}",
        );
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(repo)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            remaining, 0,
            "SNAPSHOT tombstone purged so redeploy can land"
        );

        cleanup_repo(&pool, repo).await;
    }

    #[tokio::test]
    async fn checked_cleanup_no_tombstone_proceeds() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let repo = make_repo(&pool, "maven").await;
        let path = "com/x/app/2.0.0/app-2.0.0.jar"; // immutable, but no tombstone

        // First upload (no prior tombstone) -> proceeds unconditionally.
        let res = cleanup_soft_deleted_artifact_checked(
            &pool,
            &RepositoryFormat::Maven,
            repo,
            path,
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        )
        .await;
        assert!(res.is_ok(), "first upload with no tombstone must proceed");

        cleanup_repo(&pool, repo).await;
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod like_pattern_escape_class_tests {
    // ---------------------------------------------------------------------------
    // #3500: a SQL-assembled `LIKE` pattern must escape its operand.
    //
    // The class is narrow and mechanically recognisable: a predicate that builds
    // its `LIKE` *pattern* inside SQL by concatenating an operand (`LIKE $2 ||
    // '%'`, `LIKE '%' || $2 || '%'`, `$2 LIKE a.name || '-%'`, `LIKE concat($2,
    // '%')`). At those sites the Rust call site shows a plain bind and nothing
    // hints that a pattern is being assembled, which is why four of them survived
    // the #998/#1000 escaping wave and the #3492 audit. A constant pattern
    // (`LIKE 'maven/%'`) is not in the class — escaping applies to the pattern,
    // not to the column being probed.
    //
    // WHAT ACTUALLY FIXES IT, and why this gate checks a PAIR. `ESCAPE '\'` names
    // the character Postgres already uses by default, so on its own that clause
    // changes nothing: `'ab/x' LIKE 'a\b/' || '%'` and the same predicate with
    // `ESCAPE '\'` are both true, and `_` stays a wildcard either way. What fixes
    // the bug is [`escape_like_literal`] on the value that becomes the pattern.
    // A gate that demanded only the clause would therefore be green while #3500
    // was fully live. So a site must satisfy BOTH:
    //
    //   1. an `ESCAPE` clause on the predicate, and
    //   2. either `ESCAPE ''` — for an operand derived in SQL, which the Rust
    //      helper cannot reach (see `maven_flat_attribution::
    //      metadata_rollup_dir_anchor_sql`, #3492/#3493) — or an
    //      `escape_like_literal` in the same function, for an operand that is a
    //      bind parameter.
    //
    // WHAT THIS CANNOT PROVE. Requirement 2 is function-scoped: it shows an
    // escaper is applied somewhere in the function that owns the predicate, NOT
    // that it is applied to *this* operand. A function that escapes one value and
    // binds another raw still passes. Only the per-site behavioural tests
    // (`tree.rs`, `rubygems.rs`, `repositories.rs`, `cargo.rs`,
    // `artifact_service.rs`) prove the operand half, and they are what caught the
    // bug. This gate's job is narrower: stop a NEW site in this shape from being
    // added with no escaping story at all.
    //
    // THE SECOND SHAPE (#3557): the pattern is assembled in RUST -- `format!(
    // "%{}%", q)` for a free-text search box, `format!("{}%", p)` for a prefix,
    // `format!("{}/%", key)` for a directory -- and bound whole to a bare `path
    // LIKE $2`. The SQL scanner above cannot see those: by the time the string
    // reaches SQL it is a single bind, with no concatenation to key on. So they
    // get their own scanner, keyed on the RUST literal instead, in
    // `every_rust_assembled_like_pattern_escapes_its_operand`.
    //
    // WHAT THAT ONE CANNOT PROVE EITHER -- and it matters more here, so say it
    // plainly. It is function-scoped in exactly the way requirement 2 above is:
    // it proves an escaper is used SOMEWHERE in the function that owns the
    // `format!`, not that it is used on THIS value. Four sites in #3557 itself
    // (`artifact_service`'s `list_page`/`count`/`list_for_repos_page`/
    // `count_for_repos`) escape a path prefix on the line above the search term,
    // so reverting only the search term leaves this gate green. The DB-backed
    // behavioural tests are the real regression pin for those; this gate's job
    // is narrower -- stop a NEW site in this shape from being added with no
    // escaping story at all -- and it is a lint, not a proof.
    //
    // Its shape recogniser is a `format!` whose literal ends in `%` and carries
    // an interpolation. That is broader than the `%{...}%` / `{...}%` cohort
    // #3557 first audited (it also sees `{}/%` and `{}-%`, which walked past the
    // narrow form) and still matches nothing else in the tree: a
    // `format!("%{b:02X}")` percent-encoder ends at the `}`. It does NOT see a
    // pattern built by `push_str`, `+`, `concat!` or a raw string literal;
    // those evade it, and a contributor could plausibly write them.
    //
    // It WILL over-flag a percentage string -- `format!("{:.1}%", pct)` is the
    // ordinary way to render one, and nothing distinguishes it from a prefix
    // pattern at the literal level. `backend/src` contains none today. That is
    // a false positive rather than a hole, and it fails loudly with its own
    // file and line, so the cost is one puzzled minute: name the value for what
    // it is (`percent_label`) so the failure message reads as
    // obviously-not-a-pattern, then widen this recogniser to exclude it.
    // Trading that for the two live sites the narrow form walked past is the
    // right way round for a gate whose failure mode should be noisy, never
    // silent.
    //
    // STILL OUT OF SCOPE: `LIKE ANY($n)` over a Rust-built array, where the site
    // deliberately over-fetches and re-checks the match exactly in Rust. Those
    // wrap the pattern in [`like_any_overmatch_accepted`], which the gate
    // recognises only when it encloses THAT `format!` -- a code construct that
    // has to compile, not a phrase in a comment.
    // ---------------------------------------------------------------------------
    /// A `LIKE`-family operator, in every spelling that reaches the same
    /// pattern-matching semantics. `~~` is `LIKE`'s operator form and is what
    /// `LIKE ... ESCAPE` is rewritten to before planning, so a site written
    /// that way is the same defect.
    /// One entry per predicate, not per spelling: a `NOT LIKE` is matched by
    /// `LIKE ` and every `~~` spelling (`~~*`, `!~~`, `!~~*`) by `~~`, so a
    /// single predicate is never counted twice. `LIKE ` matched inside
    /// `ILIKE ` is rejected by the preceding-character guard in [`scan`].
    const OPERATORS: &[&str] = &["ILIKE ", "LIKE ", "SIMILAR TO ", "~~"];

    /// How far past the operator the pattern expression and its `ESCAPE`
    /// clause may run. Generous enough to span a wrapped predicate, short
    /// enough that an `ESCAPE` belonging to a LATER, unrelated predicate
    /// cannot vouch for this one.
    const OPERAND_WINDOW: usize = 160;

    /// The sanctioned escapers. `escape_filename_for_like` and
    /// `escape_path_prefix` are thin wrappers that route through
    /// [`escape_like_literal`]; `the_escaper_family_all_routes_through_the_helper`
    /// pins that, so accepting them here cannot become a way in for a helper
    /// that does not actually escape.
    ///
    /// `proxy_helpers::reverse_suffix_for_like` is the reverse-then-escape
    /// form the `reverse(path)` index needs. It is named here because a caller
    /// in another file (#6989, `pypi::serve_file`) is out of reach of the
    /// same-file call-following in `escapes_operand`; the same test pins it.
    const ESCAPERS: &[&str] = &[
        "escape_like_literal(",
        "escape_filename_for_like(",
        "escape_path_prefix(",
        "reverse_suffix_for_like(",
    ];

    /// Marker for a site whose operand is escaped by a DIFFERENT function —
    /// a SQL fragment builder whose callers do the binding. It must name the
    /// binding functions, each of which is then checked for the escaper, so
    /// the exception is verified rather than merely asserted.
    const CALLER_ESCAPES_MARKER: &str = "LIKE-OPERAND-ESCAPED-BY-CALLER:";

    /// One flagged site.
    struct Offender {
        location: String,
        line: String,
        reason: &'static str,
    }

    /// Collapse every run of ASCII whitespace to one space, keeping a map from
    /// each output byte to its source line number.
    ///
    /// Wrapping is the realistic way this class re-appears: the offending
    /// lines are 80+ characters, so the next author to let rustfmt or a hand
    /// edit split `LIKE $2` from `|| '%'` would have silently disabled a
    /// line-based scanner.
    fn flatten(src: &str) -> (String, Vec<usize>) {
        let mut out = String::with_capacity(src.len());
        let mut lines = Vec::with_capacity(src.len());
        let mut line = 1usize;
        let mut in_ws = false;
        for ch in src.chars() {
            if ch == '\n' {
                line += 1;
            }
            if ch.is_ascii_whitespace() {
                if !in_ws {
                    out.push(' ');
                    lines.push(line);
                    in_ws = true;
                }
                continue;
            }
            in_ws = false;
            let mut buf = [0u8; 4];
            for _ in ch.encode_utf8(&mut buf).bytes() {
                lines.push(line);
            }
            out.push(ch);
        }
        (out, lines)
    }

    /// Whether `window` carries a real `ESCAPE` clause, i.e. `ESCAPE` followed
    /// by a quoted character. The quote requirement is what stops a trailing
    /// SQL comment (`-- TODO ESCAPE later`) from satisfying the check.
    fn escape_clause(window: &str) -> Option<&str> {
        let at = window.find("ESCAPE ")?;
        let rest = window[at + "ESCAPE ".len()..].trim_start();
        if !rest.starts_with('\'') {
            return None;
        }
        let end = rest[1..].find('\'')? + 2;
        Some(&rest[..end])
    }

    /// The source of the `fn` item containing byte offset `at`.
    ///
    /// Split on `fn` header lines rather than on column-0 braces so methods
    /// inside an `impl` are scoped to themselves. `cargo fmt --check` is
    /// enforced in CI, so a header line is reliably `…fn name(`.
    fn enclosing_fn(src: &str, at: usize) -> &str {
        let is_fn_header = |line: &str| {
            let t = line.trim_start();
            t.starts_with("fn ")
                || t.starts_with("async fn ")
                || t.starts_with("pub fn ")
                || t.starts_with("pub async fn ")
                || (t.starts_with("pub(") && t.contains(") fn "))
                || (t.starts_with("pub(") && t.contains(") async fn "))
        };
        let mut start = 0usize;
        let mut end = src.len();
        let mut header_index = 0usize;
        let mut lines: Vec<(usize, &str)> = Vec::new();
        for (index, (offset, line)) in line_offsets(src).enumerate() {
            lines.push((offset, line));
            if !is_fn_header(line) {
                continue;
            }
            if offset <= at {
                start = offset;
                header_index = index;
            } else if end == src.len() {
                end = offset;
            }
        }
        // Include the item's own doc comment and attributes: a
        // `LIKE-OPERAND-ESCAPED-BY-CALLER` marker belongs in the doc, and an
        // explanatory `///` above the `fn` line is part of the item.
        let mut from = header_index;
        while from > 0 {
            let candidate = lines[from - 1].1.trim_start();
            if candidate.starts_with("///")
                || candidate.starts_with("//")
                || candidate.starts_with("#[")
            {
                from -= 1;
                start = lines[from].0;
            } else {
                break;
            }
        }
        &src[start..end]
    }

    /// `(byte offset, line)` for every line of `src`.
    fn line_offsets(src: &str) -> impl Iterator<Item = (usize, &str)> {
        let mut offset = 0usize;
        src.split_inclusive('\n').map(move |line| {
            let at = offset;
            offset += line.len();
            (at, line.trim_end_matches('\n'))
        })
    }

    /// Every `.rs` file under `backend/src`, scanned for the class. Read at
    /// test time rather than from a hardcoded list so a NEW file carrying a
    /// new site is covered too.
    ///
    /// `pub(super)` so the #3667 gate in
    /// [`super::raw_db_error_body_class_tests`] scans the same file set
    /// instead of growing a second walker.
    pub(super) fn rust_sources() -> Vec<(std::path::PathBuf, String)> {
        let mut out = Vec::new();
        let mut stack = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        while let Some(current) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&current) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    if let Ok(src) = std::fs::read_to_string(&path) {
                        out.push((path, src));
                    }
                }
            }
        }
        assert!(!out.is_empty(), "#3500: the source scan found no files");
        out
    }

    /// Scan the tree and return `(offenders, sites_examined)`.
    fn scan() -> (Vec<Offender>, usize) {
        let mut offenders = Vec::new();
        let mut examined = 0usize;

        for (path, raw) in rust_sources() {
            // `#[cfg(test)] mod` regions are skipped rather than the whole of
            // `api/handlers/mod.rs` (#3557): this module's own prose and probe
            // strings describe the shapes both scanners hunt for, and a
            // file-wide exclusion would also blind them to the production
            // functions that live here (`escape_like_literal` among them).
            let tests = test_module_line_ranges(&raw);
            let (flat, lines) = flatten(&raw);
            for operator in OPERATORS {
                for (at, _) in flat.match_indices(operator) {
                    let from = at + operator.len();
                    let to = (from + OPERAND_WINDOW).min(flat.len());
                    let (from, to) = (floor_boundary(&flat, from), floor_boundary(&flat, to));
                    let window = predicate_window(&flat[from..to]);

                    // `LIKE ` inside `ILIKE ` is the same predicate, already
                    // matched by the `ILIKE ` entry.
                    if *operator == "LIKE "
                        && flat[..at].ends_with(|c: char| c.is_ascii_alphanumeric())
                    {
                        continue;
                    }
                    // Only a pattern ASSEMBLED in SQL is in this class. The
                    // pattern EXPRESSION ends at the next boolean operand or
                    // the end of the SQL literal; without that bound a
                    // constant pattern inherits the `||` of an unrelated
                    // predicate further down the same statement.
                    if !assembles_pattern(window) {
                        continue;
                    }
                    // A Rust string mentioning the operator inside a comment
                    // is not a predicate.
                    let line_no = lines.get(at).copied().unwrap_or(0);
                    let line = raw.lines().nth(line_no.saturating_sub(1)).unwrap_or("");
                    if line.trim_start().starts_with("//") {
                        continue;
                    }
                    if in_test_module(&tests, line_no) {
                        continue;
                    }
                    examined += 1;

                    let location = format!("{}:{}", path.display(), line_no);
                    let Some(clause) = escape_clause(window) else {
                        offenders.push(Offender {
                            location,
                            line: line.trim().to_string(),
                            reason: "no ESCAPE clause on a SQL-assembled pattern",
                        });
                        continue;
                    };
                    // `ESCAPE ''` disables escape processing: the operand is
                    // derived in SQL and the Rust helper cannot reach it.
                    if clause == "''" {
                        continue;
                    }
                    // Otherwise the operand is a bind, and the clause alone is
                    // a no-op (it names Postgres's default). Require the
                    // escaper in the same function, or a verified marker.
                    let owner = enclosing_fn(&raw, byte_of_line(&raw, line_no));
                    if escapes_operand(&raw, owner) {
                        continue;
                    }
                    if let Some(binders) = marker_binders(owner) {
                        if binders.iter().all(|name| binder_escapes(&raw, name)) {
                            continue;
                        }
                        offenders.push(Offender {
                            location,
                            line: line.trim().to_string(),
                            reason: "the marker names a binder that does not escape its operand",
                        });
                        continue;
                    }
                    offenders.push(Offender {
                        location,
                        line: line.trim().to_string(),
                        reason: "ESCAPE '\\' names Postgres's DEFAULT escape character, so it \
                                 changes nothing on its own; the bound operand must go through \
                                 one of the escape_like_literal helpers",
                    });
                }
            }
        }
        (offenders, examined)
    }

    /// Trim a raw look-ahead window to the single PREDICATE that starts at the
    /// operator: everything up to the next boolean operand or the end of the
    /// enclosing SQL string literal.
    ///
    /// Without this the `ESCAPE` check is not scoped to the operator it
    /// matched, and an `ESCAPE` belonging to a LATER predicate — even one in a
    /// different function further down the flattened file — vouches for this
    /// one. Caught in review on `… LIKE $2 || '%' ESCAPE '' AND … LIKE $3 ||
    /// '%'`, where the unescaped second predicate borrowed the first's clause.
    fn predicate_window(window: &str) -> &str {
        let mut end = window.len();
        for stop in ["\"", ";", " AND ", " OR "] {
            if let Some(at) = window.find(stop) {
                end = end.min(at);
            }
        }
        &window[..floor_boundary(window, end)]
    }

    /// Whether the pattern expression starting at `window` is ASSEMBLED in
    /// SQL rather than being a single constant, bind or column.
    ///
    /// Decided by reading the FIRST term of the pattern expression and asking
    /// whether the very next token concatenates onto it. Searching the window
    /// for a `||` anywhere instead would inherit the concatenation of an
    /// unrelated later branch of the same statement — `NOT LIKE
    /// 'oci-manifests/%'` followed twelve tokens later by a `UNION ALL SELECT
    /// 'oci-blobs/' || digest` is a constant pattern, not a member of this
    /// class.
    fn assembles_pattern(window: &str) -> bool {
        let expr = window.trim_start();
        if expr.starts_with("concat(") {
            return true;
        }
        match skip_term(expr) {
            Some(rest) => rest.trim_start().starts_with("||"),
            None => false,
        }
    }

    /// Consume one SQL term — a quoted literal, a `$n` placeholder, a `{…}`
    /// interpolation, or an identifier with an optional call/argument list —
    /// and return what follows it.
    fn skip_term(expr: &str) -> Option<&str> {
        let bytes = expr.as_bytes();
        let first = *bytes.first()?;
        let mut i = 0usize;
        match first {
            b'\'' => {
                i = 1;
                loop {
                    let close = expr[i..].find('\'')? + i;
                    // `''` is an escaped quote inside a SQL literal.
                    if bytes.get(close + 1) == Some(&b'\'') {
                        i = close + 2;
                        continue;
                    }
                    i = close + 1;
                    break;
                }
            }
            b'$' => {
                i = 1;
                while bytes.get(i).is_some_and(u8::is_ascii_alphanumeric) {
                    i += 1;
                }
            }
            b'{' => {
                i = expr.find('}')? + 1;
            }
            _ => {
                while bytes
                    .get(i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'.')
                {
                    i += 1;
                }
                if i == 0 {
                    return None;
                }
                // A call: consume the balanced argument list.
                if bytes.get(i) == Some(&b'(') {
                    let mut depth = 0usize;
                    for (offset, ch) in expr[i..].char_indices() {
                        match ch {
                            '(' => depth += 1,
                            ')' => {
                                depth -= 1;
                                if depth == 0 {
                                    i += offset + 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        expr.get(i..)
    }

    /// Byte offset of the first character of 1-based `line_no`.
    fn byte_of_line(src: &str, line_no: usize) -> usize {
        line_offsets(src)
            .nth(line_no.saturating_sub(1))
            .map(|(at, _)| at)
            .unwrap_or(0)
    }

    /// Largest index `<= at` that is a UTF-8 char boundary (the sources carry
    /// em dashes, and slicing mid-codepoint would panic).
    fn floor_boundary(src: &str, at: usize) -> usize {
        let mut at = at.min(src.len());
        while at > 0 && !src.is_char_boundary(at) {
            at -= 1;
        }
        at
    }

    /// The binder function names a [`CALLER_ESCAPES_MARKER`] comment lists.
    fn marker_binders(owner: &str) -> Option<Vec<String>> {
        let at = owner.find(CALLER_ESCAPES_MARKER)?;
        let rest = &owner[at + CALLER_ESCAPES_MARKER.len()..];
        let list = rest.lines().next()?;
        let names: Vec<String> = list
            .split(',')
            .map(|n| n.trim().trim_end_matches('.').to_string())
            .filter(|n| !n.is_empty())
            .collect();
        (!names.is_empty()).then_some(names)
    }

    /// Whether `owner` escapes the value it binds — directly, or through a
    /// helper in the same file that it calls.
    ///
    /// One level of call-following, because the escape step is routinely
    /// factored out next to the query that needs it
    /// (`proxy_helpers::reverse_suffix_for_like`, whose whole reason to exist
    /// is that the reverse must happen BEFORE the escape). Following further
    /// would start vouching for arbitrarily distant code.
    fn escapes_operand(src: &str, owner: &str) -> bool {
        if ESCAPERS.iter().any(|e| owner.contains(e)) {
            return true;
        }
        called_helpers(src, owner)
            .iter()
            .any(|body| ESCAPERS.iter().any(|e| body.contains(e)))
    }

    /// Bodies of the same-file functions `owner` calls by name.
    fn called_helpers<'a>(src: &'a str, owner: &str) -> Vec<&'a str> {
        let mut out = Vec::new();
        for (at, line) in line_offsets(src) {
            let trimmed = line.trim_start();
            let Some(rest) = trimmed
                .split_once("fn ")
                .filter(|(head, _)| head.is_empty() || head.ends_with(' '))
                .map(|(_, rest)| rest)
            else {
                continue;
            };
            let Some((name, _)) = rest.split_once('(') else {
                continue;
            };
            if name.is_empty() || !owner.contains(&format!("{name}(")) {
                continue;
            }
            out.push(enclosing_fn(src, at));
        }
        out
    }

    /// Whether the named function in `src` escapes its operand.
    fn binder_escapes(src: &str, name: &str) -> bool {
        let Some(at) = src.find(&format!("fn {name}(")) else {
            return false;
        };
        let owner = enclosing_fn(src, at);
        escapes_operand(src, owner)
    }

    /// The whole class, in one assertion. A new site that assembles its
    /// pattern in SQL without an escaping story fails here with its own file
    /// and line.
    #[test]
    fn every_sql_assembled_like_pattern_escapes_its_operand() {
        let (offenders, examined) = scan();
        assert!(
            examined >= 10,
            "#3500: the scan examined only {examined} SQL-assembled pattern sites (13 at \
             the time of writing); it has stopped recognising the shape and would pass \
             vacuously"
        );
        assert!(
            offenders.is_empty(),
            "#3500: a `LIKE` pattern assembled in SQL must escape its operand. Use \
             `escape_like_literal` on the bound value and match under `ESCAPE '\\'` \
             when the operand is a Rust value; use `ESCAPE ''` when it is a SQL \
             expression the helper cannot reach. Offenders:\n{}",
            offenders
                .iter()
                .map(|o| format!("  {}: {}\n      -> {}", o.location, o.line, o.reason))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// The scanner's own recognisers, pinned against the evasions found in
    /// review: an `ESCAPE '\'` clause with a raw operand (#3500 fully live and
    /// the gate green), a predicate wrapped across lines, the `~~` operator
    /// form, `concat()`, a trailing SQL comment containing the word ESCAPE,
    /// and two predicates on one line where only the first is escaped.
    #[test]
    fn the_scanner_recognises_the_shapes_it_claims_to() {
        // The pattern-assembly recogniser.
        for probe in [
            "path LIKE $2 || '%'",
            "path LIKE $2\n    || '%'",
            "path LIKE\n    $2 || '%'",
            "name ILIKE '%' || $2 || '%'",
            "path ~~ $2 || '%'",
            "path LIKE concat($2, '%')",
            "path SIMILAR TO $2 || '%'",
        ] {
            assert!(
                assembled_sites(probe) >= 1,
                "the scanner must see a SQL-assembled pattern in {probe:?}"
            );
        }
        // Two predicates on one line: BOTH must be examined.
        assert_eq!(
            assembled_sites("a.path LIKE $2 || '%' AND b.path LIKE $3 || '%'"),
            2,
            "a second predicate on the same line must not be skipped"
        );
        // A constant pattern is not in the class.
        for probe in ["path LIKE 'maven/%'", "path LIKE ANY($2)"] {
            assert_eq!(
                assembled_sites(probe),
                0,
                "{probe:?} assembles no pattern in SQL and is out of this class"
            );
        }
        // The ESCAPE recogniser.
        assert!(escape_clause(" $2 || '%' ESCAPE '\\' AND x").is_some());
        assert!(escape_clause(" $2 || '%' ESCAPE '' AND x").is_some());
        assert_eq!(escape_clause(" $2 || '%' ESCAPE '' AND x"), Some("''"));
        assert!(
            escape_clause(" $2 || '%' -- TODO ESCAPE later").is_none(),
            "the word ESCAPE in a trailing SQL comment is not an ESCAPE clause"
        );
        // The clause must belong to THIS operator, not a later predicate.
        assert!(
            escape_clause(predicate_window(
                " $3 || '%'\" ); fn other() { LIKE $2 ESCAPE '\\'"
            ))
            .is_none(),
            "an ESCAPE clause further down the flattened file must not vouch for an \
             unescaped predicate"
        );
        assert!(
            escape_clause(predicate_window(" $2 || '%' ESCAPE '' AND b.path LIKE $3")).is_some(),
            "the predicate's own clause must still be found"
        );
    }

    /// Count the SQL-assembled sites the scanner finds in a snippet, using the
    /// same recogniser [`scan`] uses.
    fn assembled_sites(probe: &str) -> usize {
        let (flat, _) = flatten(probe);
        let mut n = 0;
        for operator in OPERATORS {
            for (at, _) in flat.match_indices(operator) {
                if *operator == "LIKE " && flat[..at].ends_with(|c: char| c.is_ascii_alphanumeric())
                {
                    continue;
                }
                let from = at + operator.len();
                let to = (from + OPERAND_WINDOW).min(flat.len());
                let window = &flat[floor_boundary(&flat, from)..floor_boundary(&flat, to)];
                if assembles_pattern(window) {
                    n += 1;
                }
            }
        }
        n
    }

    /// The wrappers [`ESCAPERS`] accepts must really escape. Without this,
    /// adding a name to that list would be a way to silence the gate.
    #[test]
    fn the_escaper_family_all_routes_through_the_helper() {
        let src = include_str!("mod.rs");
        for wrapper in ["escape_filename_for_like", "escape_path_prefix"] {
            let at = src
                .find(&format!("pub fn {wrapper}("))
                .unwrap_or_else(|| panic!("{wrapper} is defined here"));
            assert!(
                enclosing_fn(src, at).contains("escape_like_literal("),
                "#3500: `{wrapper}` is accepted as an escaper by the class gate, so it \
                 must route through `escape_like_literal`"
            );
        }
        let helpers = include_str!("proxy_helpers.rs");
        let at = helpers
            .find("fn reverse_suffix_for_like(")
            .expect("reverse_suffix_for_like is defined in proxy_helpers.rs");
        assert!(
            enclosing_fn(helpers, at).contains("escape_like_literal("),
            "#3500: `reverse_suffix_for_like` is accepted as an escaper by the class \
             gate, so it must route through `escape_like_literal`"
        );
    }

    // -----------------------------------------------------------------------
    // #3557: the same class, assembled in RUST instead of in SQL.
    // -----------------------------------------------------------------------

    /// The identity wrapper a site uses to say, in code, that its pattern is
    /// deliberately bound unescaped because the query fans it out through
    /// `LIKE ANY($n)` and re-checks each row in Rust.
    ///
    /// Checked as an ENCLOSING CALL on the very `format!` it excuses, not as a
    /// phrase anywhere in the function — the previous comment marker was
    /// satisfied by two lines of prose, which is not an exception a gate can
    /// rely on.
    const OVERMATCH_WRAPPER: &str = "like_any_overmatch_accepted(";

    /// Whether a `format!` literal IS a `LIKE` pattern: it ends in `%` and
    /// carries at least one interpolation.
    ///
    /// Deliberately broader than the `%{…}%` / `{…}%` cohort #3557 audited, so
    /// that a directory prefix (`"{}/%"`, `services/migration_service.rs`) or a
    /// segment join (`"{}-%"`, `api/handlers/maven.rs`) is in the class too —
    /// both are ordinary Rust-assembled `LIKE` prefixes and the narrow form
    /// missed them. `{{`/`}}` (an escaped brace, so no interpolation at all)
    /// disqualifies, and so does a literal that merely CONTAINS a `%`: the
    /// percent-encoders in `saml_service`, `sync_worker` and
    /// `popularity_source` all write `format!("%{b:02X}")`, which ends at the
    /// `}`.
    fn rust_like_pattern_literal(literal: &str) -> bool {
        if !literal.ends_with('%') || literal.contains("{{") || literal.contains("}}") {
            return false;
        }
        let Some(open) = literal.find('{') else {
            return false;
        };
        literal[open..].find('}').is_some()
    }

    /// Byte offset of every `format!("…")` in `src` whose literal is a
    /// Rust-assembled `LIKE` pattern. The literals in this class hold no
    /// escapes, so the closing quote is the next one.
    fn rust_assembled_pattern_sites(src: &str) -> Vec<usize> {
        let mut out = Vec::new();
        for (at, _) in src.match_indices("format!(") {
            let rest = &src[at + "format!(".len()..];
            // rustfmt wraps a long `format!` after the paren, so the literal
            // is not reliably on the same line as the macro.
            let Some(quoted) = rest.trim_start().strip_prefix('"') else {
                continue;
            };
            let Some(end) = quoted.find('"') else {
                continue;
            };
            if rust_like_pattern_literal(&quoted[..end]) {
                out.push(at);
            }
        }
        out
    }

    /// 1-based, inclusive line ranges covered by `#[cfg(test)] mod … { … }`.
    ///
    /// Test fixtures build `LIKE` patterns out of literals they chose
    /// themselves (`target_has_artifact(pool, repo, "pr1940/x")` in
    /// `approval.rs` and `promotion.rs`), and this module's own prose and probe
    /// strings spell out the shapes both scanners hunt for. Skipping the
    /// regions rather than whole files is what lets both scanners cover
    /// `api/handlers/mod.rs`, which holds production code including
    /// [`escape_like_literal`] itself. A `#[cfg(test)] use …` — a test-only
    /// import, of which `terraform.rs` has two ABOVE its production code —
    /// introduces no region, so the check is on the attributed ITEM.
    pub(super) fn test_module_line_ranges(src: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let lines: Vec<&str> = src.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if line.trim() != "#[cfg(test)]" {
                continue;
            }
            let indent = &line[..line.len() - line.trim_start().len()];
            // The attributed ITEM, skipping further attributes and comments.
            // A `#[cfg(test)] use …` (a test-only import, of which
            // `terraform.rs` has two ABOVE its production code) opens no
            // region, so the check is on the item and not on the attribute.
            let Some(item) = lines[index + 1..].iter().find(|l| {
                let t = l.trim_start();
                !(t.starts_with("//") || t.starts_with("#["))
            }) else {
                continue;
            };
            let item = item.trim_end();
            let item = item.trim_start();
            if !(item.starts_with("mod ") || item.contains(" mod ")) {
                continue;
            }
            // An OUT-OF-LINE declaration (`#[cfg(test)] mod tests;`) opens no
            // brace, so there is no region: its body is a separate file, which
            // is scanned on its own terms. Searching for a closing brace here
            // would find an unrelated one further down and silently swallow
            // every line between — live in this tree at `api/handlers/mod.rs`
            // (`mod test_db_helpers;`) and `formats/mod.rs` (`mod
            // format_tests;`), which between them hid ~140 production lines
            // including the whole `FormatHandler` trait.
            if item.ends_with(';') {
                continue;
            }
            // The module ends at the first line that is this item's indent
            // followed by a bare `}`. Anchoring on indentation rather than
            // counting braces is what keeps a `'{'` char literal or an
            // unbalanced brace inside a string — both of which this very
            // module contains — from ending the region early and silently
            // re-exposing the scanners' own probe strings as offenders.
            //
            // A trailing comment on that brace (`} // end of tests`) is still
            // the brace: comparing the raw line would walk past it to the next
            // one at the same indent — the closing brace of a PRODUCTION item
            // — and absorb it.
            let closing = format!("{indent}}}");
            let Some(offset) = lines[index + 1..]
                .iter()
                .position(|l| strip_trailing_comment(l) == closing)
            else {
                continue;
            };
            out.push((index + 1, index + 1 + offset + 1));
        }
        out
    }

    /// `line` with a trailing `//` comment and trailing whitespace removed.
    /// Only used to recognise a block's closing brace, so a `//` inside a
    /// string literal on such a line is not a concern — a line that closes a
    /// block at its item's indent carries nothing else.
    fn strip_trailing_comment(line: &str) -> &str {
        match line.find("//") {
            Some(at) => line[..at].trim_end(),
            None => line.trim_end(),
        }
    }

    /// Whether 1-based `line_no` falls inside any range from
    /// [`test_module_line_ranges`].
    fn in_test_module(ranges: &[(usize, usize)], line_no: usize) -> bool {
        ranges
            .iter()
            .any(|(from, to)| line_no >= *from && line_no <= *to)
    }

    /// `owner` from its `fn` header onward, i.e. with the doc comment
    /// [`enclosing_fn`] deliberately includes stripped off. Anything that must
    /// be true of the CODE is checked against this, not against prose.
    fn fn_body(owner: &str) -> &str {
        line_offsets(owner)
            .find(|(_, line)| {
                let t = line.trim_start();
                t.starts_with("fn ")
                    || t.starts_with("async fn ")
                    || t.starts_with("pub fn ")
                    || t.starts_with("pub async fn ")
                    || (t.starts_with("pub(") && t.contains(") fn "))
                    || (t.starts_with("pub(") && t.contains(") async fn "))
            })
            .map(|(at, _)| &owner[at..])
            .unwrap_or(owner)
    }

    /// Whether the `format!` at `at` is directly enclosed by
    /// [`OVERMATCH_WRAPPER`]. Value-scoped, unlike everything else here: it
    /// excuses one expression, not a function.
    fn wrapped_in_overmatch_marker(src: &str, at: usize) -> bool {
        src[..at].trim_end().ends_with(OVERMATCH_WRAPPER)
    }

    /// Scan the tree for Rust-assembled patterns; `(offenders, examined)`.
    fn scan_rust_assembled() -> (Vec<Offender>, usize) {
        let mut offenders = Vec::new();
        let mut examined = 0usize;

        for (path, raw) in rust_sources() {
            let tests = test_module_line_ranges(&raw);
            for at in rust_assembled_pattern_sites(&raw) {
                let line_no = raw[..at].matches('\n').count() + 1;
                if in_test_module(&tests, line_no) {
                    continue;
                }
                let line = raw.lines().nth(line_no - 1).unwrap_or("");
                // Prose quoting the shape is not a site; the SQL scanner above
                // makes the same exclusion.
                if line.trim_start().starts_with("//") {
                    continue;
                }
                examined += 1;
                let owner = enclosing_fn(&raw, at);
                // The over-match opt-out needs BOTH halves: the wrapper around
                // THIS `format!` (value-scoped — a wrapper on a different
                // pattern in the same function excuses nothing), and a real
                // `LIKE ANY` in the function's BODY. The wrapper alone would
                // let an ordinary search site be silenced by wrapping it; the
                // `LIKE ANY` alone was the round-1 defect, satisfiable by two
                // lines of prose, which is why it is matched below the `fn`
                // header rather than across the doc comment `enclosing_fn`
                // deliberately includes.
                if wrapped_in_overmatch_marker(&raw, at) && fn_body(owner).contains("LIKE ANY(") {
                    continue;
                }
                if escapes_operand(&raw, owner) {
                    continue;
                }
                offenders.push(Offender {
                    location: format!("{}:{}", path.display(), line_no),
                    line: line.trim().to_string(),
                    reason: "a pattern built in Rust binds whole, so the SQL text shows \
                             nothing to key on; the interpolated value must go through \
                             one of the escape_like_literal helpers BEFORE the `%` is \
                             appended",
                });
            }
        }
        (offenders, examined)
    }

    /// The Rust-assembled half of the class (#3557), in one assertion.
    ///
    /// A LINT, not a proof. It is function-scoped in the same way the SQL gate
    /// above is: it shows an escaper is applied somewhere in the function that
    /// owns the `format!`, NOT that it is applied to this value. Four sites
    /// this very issue fixed (`artifact_service`'s `list_page`, `count`,
    /// `list_for_repos_page`, `count_for_repos`) escape a path prefix on the
    /// line above the search term, so reverting only the search term keeps
    /// this green — the DB-backed behavioural tests are what fail there, and
    /// they are the real regression pin. What this gate buys is the NEW site:
    /// one added in this shape with no escaping story at all fails the build
    /// with its own file and line.
    #[test]
    fn every_rust_assembled_like_pattern_escapes_its_operand() {
        let (offenders, examined) = scan_rust_assembled();
        assert!(
            examined >= 20,
            "#3557: the scan examined only {examined} Rust-assembled pattern sites (32 at \
             the time of writing); it has stopped recognising the shape and would pass \
             vacuously"
        );
        assert!(
            offenders.is_empty(),
            "#3557: a `LIKE` pattern assembled in Rust must escape the value it \
             interpolates. Wrap it in `escape_like_literal` before appending the `%`, \
             and match it under `ESCAPE '\\'`. Offenders:\n{}",
            offenders
                .iter()
                .map(|o| format!("  {}: {}\n      -> {}", o.location, o.line, o.reason))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// The Rust scanner's own recognisers, pinned against the shapes that made
    /// the #3557 audit a per-site read rather than a sweep, and against the
    /// evasions found in review.
    #[test]
    fn the_rust_pattern_scanner_recognises_the_shapes_it_claims_to() {
        for probe in [
            "%{}%",
            "{}%",
            "%{q}%",
            "{prefix}%",
            // Widened in review: these are ordinary Rust-assembled prefixes
            // and the narrow `%{…}%`/`{…}%` form walked past live ones.
            "{}/%",
            "{}-%",
            "{}/{}%",
            // A trailing `%%` is the same LIKE pattern with one literal `%`.
            "%{}%%",
        ] {
            assert!(
                rust_like_pattern_literal(probe),
                "{probe:?} is a Rust-assembled LIKE pattern"
            );
        }
        // A `%` that is not a wildcard: percent-encoders, a path join with no
        // trailing `%`, and a literal with no interpolation at all.
        for probe in ["%{b:02X}", "%{:02x}{}", "{}", "%%", "{}/%/", "{{}}%"] {
            assert!(
                !rust_like_pattern_literal(probe),
                "{probe:?} is not a LIKE pattern"
            );
        }
        // Wrapped by rustfmt: the literal need not share the macro's line.
        assert_eq!(
            rust_assembled_pattern_sites("let p = format!(\n    \"%{}%\",\n    q,\n);").len(),
            1,
            "a `format!` wrapped after the paren must still be seen"
        );
        // `#[cfg(test)] use` starts no region; `#[cfg(test)] mod` does.
        let src =
            "#[cfg(test)]\nuse bytes::Bytes;\nfn f() {}\n#[cfg(test)]\nmod t {\n    fn g() {}\n}\n";
        let ranges = test_module_line_ranges(src);
        assert_eq!(ranges.len(), 1, "only the `mod` item introduces a region");
        assert_eq!(
            ranges[0],
            (4, 7),
            "the region must span the test module only, not the test-only import above it"
        );
        assert!(!in_test_module(&ranges, 3), "`fn f` is production code");
        assert!(
            in_test_module(&ranges, 6),
            "`fn g` is inside the test module"
        );
        // A brace inside a string or a `'{'` char literal must not end the
        // region early — this module itself contains both.
        let tricky = "#[cfg(test)]\nmod t {\n    fn g() { let _ = \"{\"; }\n}\nfn after() {}\n";
        let ranges = test_module_line_ranges(tricky);
        assert_eq!(
            ranges,
            vec![(1, 4)],
            "an unbalanced brace in a string must not end the region early"
        );
        assert!(
            !in_test_module(&ranges, 5),
            "production code after the module stays scanned"
        );
        // An OUT-OF-LINE `#[cfg(test)] mod name;` opens no region at all.
        // Before this was handled, the search for a closing brace found an
        // unrelated one and swallowed everything up to it — live in this very
        // file (`mod test_db_helpers;`) and in `formats/mod.rs`.
        let out_of_line = "#[cfg(test)]\nmod b_tests;\npub fn prod() {\n    let _ = 1;\n}\n";
        assert!(
            test_module_line_ranges(out_of_line).is_empty(),
            "an out-of-line test module declaration opens no region"
        );
        // The same shape with an inner attribute and a doc comment in between.
        let out_of_line_attrs =
            "#[cfg(test)]\n/// docs\n#[allow(dead_code)]\npub(crate) mod c;\npub fn prod() {\n}\n";
        assert!(
            test_module_line_ranges(out_of_line_attrs).is_empty(),
            "attributes and docs before an out-of-line declaration change nothing"
        );
        // A trailing comment on the closing brace is still the closing brace.
        // Comparing raw lines walked past it to the NEXT brace at that indent
        // — a production item's — and absorbed everything between.
        let commented = "#[cfg(test)]\nmod d {\n    fn t() {}\n} // end of d\npub fn prod() {\n    let _ = 1;\n}\n";
        let ranges = test_module_line_ranges(commented);
        assert_eq!(
            ranges,
            vec![(1, 4)],
            "a trailing comment on the closing brace must not extend the region"
        );
        assert!(
            !in_test_module(&ranges, 6),
            "production code after a commented closing brace stays scanned"
        );
        // `fn_body` drops the doc comment `enclosing_fn` includes, so a phrase
        // in prose cannot satisfy a check meant for code.
        let documented = "/// mentions LIKE ANY( in prose\nfn f() {\n    let _ = 1;\n}\n";
        assert!(
            !fn_body(documented).contains("LIKE ANY("),
            "a doc comment must not satisfy a check on the function body"
        );
        assert!(
            fn_body("fn f() {\n    let sql = \"x LIKE ANY($1)\";\n}\n").contains("LIKE ANY("),
            "the body's own SQL must still satisfy it"
        );
        // The over-match wrapper excuses the expression it encloses, and only
        // that one: a mention elsewhere on the line does not count.
        let wrapped = "let p = like_any_overmatch_accepted(format!(\"{}%\", x));";
        let at = wrapped.find("format!(").unwrap();
        assert!(wrapped_in_overmatch_marker(wrapped, at));
        let adjacent = "// like_any_overmatch_accepted(\nlet p = format!(\"{}%\", x);";
        let at = adjacent.find("format!(").unwrap();
        assert!(
            !wrapped_in_overmatch_marker(adjacent, at),
            "a mention of the wrapper that does not enclose the format! must not excuse it"
        );
    }

    /// The wrapper the gate accepts must be an identity function, so that
    /// naming it can never change what is bound — the whole point of using a
    /// call rather than a comment is that it is checkable, and this is the
    /// check.
    #[test]
    fn the_overmatch_wrapper_returns_its_input_unchanged() {
        for probe in ["", "%", r"com/example/lib_1%/", "plain"] {
            assert_eq!(
                super::like_any_overmatch_accepted(probe.to_string()),
                probe,
                "`like_any_overmatch_accepted` must not alter the pattern"
            );
        }
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod raw_error_body_class_tests {
    // ---------------------------------------------------------------------------
    // #3667 / #3718: a format handler must not interpolate a database, storage,
    // IO or service error into its own response body.
    //
    // #3623/#3666 sanitised [`super::db_err`], the shared helper. A larger group
    // of sites never called it: they hold a format-specific error envelope (Git
    // LFS `{"message": …}`, Connect `{"code","message"}`, Swift
    // `application/problem+json`, npm `{"error": …}`, the plain-text tuples the
    // native handlers return) and so built the body themselves, interpolating the
    // raw error. #3667 swept the 39 sites that spelled it `Database error: {e}`
    // and gated that one phrasing; the #3711 audit measured that the same class
    // survives under other wordings, which the gate could not see (#3718):
    //
    //   * `Storage error: {e}` — the filesystem backend's `Display` renders the
    //     internal storage KEY and the OS error text (`storage/filesystem.rs`),
    //     and the object-store backends add bucket and endpoint detail;
    //   * `IO error: {e}` — errno plus whatever path a wrapping layer added;
    //   * `Failed to <verb> …: {e}` — the hex/rpm/debian/alpine signing-key
    //     lookups, the goproxy sumdb fetch (the configured upstream URL), the
    //     protobuf tar/gzip builders, the helm/pub staged-archive opens.
    //
    // WHAT THIS GATE CHECKS. The literal is what makes the class mechanically
    // recognisable, so the gate is a grep, in the shape of the #3500 one: no
    // `.rs` file under `api/handlers` may contain a format string that begins
    // `Database error: {`, `Storage error: {`, `IO error: {` or
    // `Failed to <verb> …: {` outside its `#[cfg(test)]` modules.
    //
    // It is deliberately broader than the `format!(` the issue names. A
    // `write!`, a `format_args!`, an `AppError::Internal(format!(…))`, or a
    // `format!(` that rustfmt has wrapped onto its own line all reach the same
    // body with the same text, and keying on the string literal — which
    // rustfmt never splits — catches every spelling.
    //
    // WHAT IT DELIBERATELY DOES NOT FLAG.
    //   * A server-side LOG. Naming the operation and the error is the whole
    //     point there, and the fixes in this class all MOVE the error into one.
    //   * A `format!` handed to an `AppError` variant whose `user_message` is
    //     already generic (`Internal`, `Storage`, `Io`, `Config`, `Database`,
    //     `Sqlx`, `Migration`, `Json`, `Jwt`, `Wasm`, `AddrParse`): those bodies
    //     are sanitised by `AppError::into_response`, and the `format!` is what
    //     reaches the log.
    //   * The sites in [`CLASSIFIED`], each of which interpolates the CALLER's
    //     own input (a multipart read, a parse of the archive they just
    //     uploaded) or the OPERATOR's own configuration on an admin-only route.
    //     Echoing those back is the diagnostic, not the leak — but a NEW site
    //     has to be classified deliberately rather than by copy-paste, which is
    //     the failure mode a 39-site sweep has.
    //
    // WHAT IT CANNOT PROVE. It is a lint on four phrasings, not a proof that no
    // body leaks a driver message: a site that invents different wording
    // (`format!("Query failed: {e}")`) walks straight past it. The behavioural
    // tests in each handler are what pin the bodies.
    // ---------------------------------------------------------------------------
    use super::like_pattern_escape_class_tests::{rust_sources, test_module_line_ranges};

    /// The recognisable head of an interpolating `Database error: …` format
    /// string (#3667). The trailing `{` is what separates it from a constant
    /// message.
    const DB_NEEDLE: &str = "\"Database error: {";

    /// #3718's storage and IO wordings for the same class. `I/O error: {` is
    /// preventive — `upload.rs` answers a constant `"I/O error"` today — so the
    /// gate covers the spelling a future site is as likely to reach for.
    ///
    /// #3907 adds the two wordings the detailed health payload used for the
    /// filesystem probe, which interpolated the same `std::io::Error`.
    const STORAGE_NEEDLES: &[&str] = &[
        "\"Storage error: {",
        "\"IO error: {",
        "\"I/O error: {",
        "\"Storage path not accessible: {",
        "\"Storage write failed: {",
    ];

    /// `AppError` variants whose [`crate::error::AppError::user_message`] is a
    /// fixed string, so a `format!` passed to them never reaches a client. The
    /// message still reaches the log through `AppError::into_response`, which
    /// is exactly where this class is supposed to end up.
    const SANITISED_APPERROR: &[&str] = &[
        "AppError::Internal(",
        "AppError::Storage(",
        "AppError::Io(",
        "AppError::Config(",
        "AppError::Database(",
        "AppError::Sqlx(",
        "AppError::Migration(",
        "AppError::Json(",
        "AppError::Jwt(",
        "AppError::Wasm(",
        "AppError::AddrParse(",
    ];

    /// Logging macros. A needle inside one of these is the FIX, not the defect.
    const LOG_MACROS: &[&str] = &[
        "tracing::warn!(",
        "tracing::error!(",
        "tracing::info!(",
        "tracing::debug!(",
        "tracing::trace!(",
        "warn!(",
        "error!(",
        "info!(",
        "debug!(",
        "trace!(",
    ];

    /// Sites #3718 deliberately left interpolating, with the reason, keyed on
    /// (file, message head). Two classes, both the opposite of the defect:
    ///
    ///   * CALLER INPUT — the interpolated error describes the request the
    ///     caller just made (a truncated multipart field, a malformed
    ///     `composer.json` inside the archive they are publishing). It names no
    ///     server path, key or driver text, and suppressing it would turn a
    ///     fixable 400 into an opaque one.
    ///   * OPERATOR CONFIG — the interpolated error describes something the
    ///     operator configured (a migration source connection, an IdP's
    ///     published JWK, the jemalloc profiler, a remote repository's upstream
    ///     URL), on a diagnostic route whose entire job is reporting why that
    ///     configuration did not work. All are admin-gated:
    ///     `POST /repositories/{key}/test-upstream` needs repository admin,
    ///     and its "Failed to reach upstream" error is built from the HTTP
    ///     client error without the request URL, so it names no credentials
    ///     stored in the upstream URL.
    ///
    /// A third group needs no entry: the webhook retry worker and the Incus
    /// session reaper build these strings for a background task's log, not for
    /// a response, and their `format!`s are matched by the log/`AppError` rules
    /// above or never leave the crate — they are listed here anyway because
    /// their `Result<_, String>` shape makes that invisible at the call site.
    const CLASSIFIED: &[(&str, &str, &str)] = &[
        // --- caller input -------------------------------------------------
        ("ansible.rs", "Failed to read sha256", "caller input"),
        ("ansible.rs", "Failed to read metadata JSON", "caller input"),
        ("chef.rs", "Failed to read cookbook JSON", "caller input"),
        (
            "composer.rs",
            "Failed to parse composer.json from archive",
            "caller input",
        ),
        (
            "hex.rs",
            "Failed to parse stored hex tarball",
            "caller input",
        ),
        ("hex.rs", "Failed to read metadata.config", "caller input"),
        ("hex.rs", "Failed to read CHECKSUM", "caller input"),
        (
            "nuget.rs",
            "Failed to read .nuspec from package",
            "caller input",
        ),
        ("plugins.rs", "Failed to read file", "caller input"),
        ("proxy_helpers.rs", "Failed to read file", "caller input"),
        (
            "proxy_helpers.rs",
            "Failed to read metadata JSON",
            "caller input",
        ),
        (
            "pub_registry.rs",
            "Failed to read pubspec.yaml",
            "caller input",
        ),
        (
            "pub_registry.rs",
            "Failed to parse pubspec.yaml",
            "caller input",
        ),
        (
            "repositories.rs",
            "Failed to read path field",
            "caller input",
        ),
        // --- operator config, admin-only ----------------------------------
        (
            "health.rs",
            "Failed to activate profiling",
            "operator config",
        ),
        (
            "health.rs",
            "Failed to deactivate profiling",
            "operator config",
        ),
        ("health.rs", "Failed to dump profile", "operator config"),
        (
            "health.rs",
            "Failed to encode CPU profile",
            "operator config",
        ),
        (
            "health.rs",
            "Failed to start CPU profiler",
            "operator config",
        ),
        (
            "health.rs",
            "Failed to build CPU profile",
            "operator config",
        ),
        ("health.rs", "Failed to read profile", "operator config"),
        ("migration.rs", "Failed to create client", "operator config"),
        (
            "migration.rs",
            "Failed to create Nexus client",
            "operator config",
        ),
        (
            "migration.rs",
            "Failed to load encryption key",
            "operator config",
        ),
        (
            "migration.rs",
            "Failed to decrypt credentials",
            "operator config",
        ),
        (
            "migration.rs",
            "Failed to parse credentials",
            "operator config",
        ),
        (
            "repositories.rs",
            "Failed to reach upstream",
            "operator config",
        ),
        (
            "sso.rs",
            "Failed to build legacy RSA public key",
            "operator config",
        ),
        // --- never reaches a response -------------------------------------
        (
            "incus.rs",
            "Failed to reap stale sessions",
            "background task",
        ),
        (
            "webhooks.rs",
            "Failed to claim retry queue",
            "background task",
        ),
        (
            "webhooks.rs",
            "Failed to build HTTP client",
            "background task",
        ),
        ("webhooks.rs", "Failed to fetch webhook", "background task"),
    ];

    /// Whether `line` carries a `"Failed to <verb> …: {` format string.
    ///
    /// Hand-rolled rather than a regex so the gate keeps the shape of its
    /// siblings: find each `"Failed to ` opening, and report a hit when the
    /// literal it opens goes on to interpolate (`: {`). A `Failed to` that
    /// ends its literal before any `: {` — the fixed text this sweep leaves
    /// behind — is not a hit.
    fn interpolates_a_failed_to_literal(line: &str) -> bool {
        let mut rest = line;
        while let Some(start) = rest.find("\"Failed to ") {
            // Skip the opening quote so the next `"` is the closing one.
            let after = &rest[start + 1..];
            match after.find('"') {
                Some(end) => {
                    if after[..end].contains(": {") {
                        return true;
                    }
                    rest = &after[end + 1..];
                }
                None => return false,
            }
        }
        false
    }

    /// Whether the line carries one of the fixed needles.
    fn carries_a_needle(line: &str) -> bool {
        line.contains(DB_NEEDLE)
            || STORAGE_NEEDLES.iter().any(|n| line.contains(n))
            || interpolates_a_failed_to_literal(line)
    }

    /// Whether the line falls inside one of `ranges` (1-based).
    fn in_test_module(ranges: &[(usize, usize)], line: usize) -> bool {
        ranges
            .iter()
            .any(|(start, end)| line >= *start && line <= *end)
    }

    /// Whether the line is entirely a comment. Prose is not a response body,
    /// and this module's own prose spells out every shape it hunts for.
    ///
    /// #3718 tightened this. The #3667 version treated ANY line whose first
    /// non-space character is `*` as a comment, on the assumption that it was
    /// the continuation of a `/* … */` block. That is also the shape of a
    /// pointer/`RefMut` write — `*slot = format!("Storage error: {e}")` — so a
    /// site written that way walked straight past the gate. `*` now counts
    /// only while a block comment is actually open, which the caller tracks
    /// line by line; `//`, `///` and `/*` are unambiguous on their own.
    fn is_comment(line: &str, in_block_comment: bool) -> bool {
        if in_block_comment {
            return true;
        }
        let trimmed = line.trim_start();
        trimmed.starts_with("//") || trimmed.starts_with("/*")
    }

    /// Update the "inside a `/* … */`" state after `line`.
    ///
    /// A block comment only OPENS on a line that starts with `/*`, which is
    /// how every block comment in this tree is written. Accepting `/*`
    /// anywhere on the line would let a string literal open one and never
    /// close it — `swift.rs` registers the axum route
    /// `"/:repo_key/:scope/:name/*version_path"` on line 42, which would put
    /// the whole rest of the file "inside a comment" and silently switch the
    /// gate off for it. The state is only consulted to EXCUSE a line, so it
    /// must fail towards scanning.
    fn track_block_comment(line: &str, in_block_comment: bool) -> bool {
        if in_block_comment {
            return !line.contains("*/");
        }
        line.trim_start().starts_with("/*") && !line.trim_start()[2..].contains("*/")
    }

    /// Whether the needle on this line is an argument of a logging macro —
    /// either on the same line, or one opened in the few lines above it, which
    /// is how rustfmt renders a multi-argument `warn!`.
    fn inside_a_log_macro(lines: &[&str], index: usize) -> bool {
        if LOG_MACROS.iter().any(|m| lines[index].contains(m)) {
            return true;
        }
        let start = index.saturating_sub(3);
        lines[start..index].iter().any(|previous| {
            let trimmed = previous.trim_end();
            trimmed.ends_with("!(") && LOG_MACROS.iter().any(|m| trimmed.ends_with(m))
        })
    }

    /// Whether the `format!` on this line (or opened just above it) is handed
    /// to an `AppError` variant that sanitises its own message.
    fn inside_a_sanitised_apperror(lines: &[&str], index: usize) -> bool {
        let start = index.saturating_sub(3);
        lines[start..=index]
            .iter()
            .any(|line| SANITISED_APPERROR.iter().any(|v| line.contains(v)))
    }

    /// Whether the line is one of the deliberately classified sites.
    fn classified(file: &str, line: &str) -> bool {
        CLASSIFIED
            .iter()
            .any(|(f, message, _)| *f == file && line.contains(message))
    }

    /// Every offending site under `api/handlers`, as `file:line: source`.
    fn offenders() -> (Vec<String>, usize) {
        let mut out: Vec<String> = Vec::new();
        let mut files = 0usize;

        for (path, src) in rust_sources() {
            if !path.to_string_lossy().contains("api/handlers") {
                continue;
            }
            files += 1;
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            // Skip `#[cfg(test)] mod` regions rather than whole files: this
            // module's own prose and needles spell out the shape it hunts for,
            // and the per-handler regression tests quote the old bodies.
            let tests = test_module_line_ranges(&src);
            let lines: Vec<&str> = src.lines().collect();
            let mut in_block_comment = false;
            for (index, line) in lines.iter().enumerate() {
                let was_in_block = in_block_comment;
                in_block_comment = track_block_comment(line, in_block_comment);
                let number = index + 1;
                if !carries_a_needle(line)
                    || is_comment(line, was_in_block)
                    || in_test_module(&tests, number)
                    || inside_a_log_macro(&lines, index)
                    || inside_a_sanitised_apperror(&lines, index)
                    || classified(&name, line)
                {
                    continue;
                }
                out.push(format!("{name}:{number}: {}", line.trim()));
            }
        }
        (out, files)
    }

    #[test]
    fn no_handler_builds_a_raw_database_error_body_3667() {
        let (offenders, files) = offenders();
        let offenders: Vec<String> = offenders
            .into_iter()
            .filter(|site| site.contains(DB_NEEDLE))
            .collect();
        assert!(
            files > 30,
            "#3667: the handler scan found only {files} files; the walk is broken"
        );
        assert!(
            offenders.is_empty(),
            "#3667: a format handler must not interpolate a database error into its \
             response body — anonymous callers on public repositories receive it \
             verbatim. Keep the format's envelope and pass \
             `crate::api::handlers::db_err_message(&e)` for the message (and \
             `db_status(&e)` for the status). Offending sites:\n{}",
            offenders.join("\n")
        );
    }

    #[test]
    fn no_handler_interpolates_a_storage_io_or_service_error_into_its_body_3718() {
        let (offenders, files) = offenders();
        assert!(
            files > 30,
            "#3718: the handler scan found only {files} files; the walk is broken"
        );
        assert!(
            offenders.is_empty(),
            "#3718: a format handler must not interpolate a storage, IO or service \
             error into its response body — the filesystem backend's Display carries \
             the internal storage key and the OS error text, and a reqwest error \
             carries the configured upstream URL. Keep the format's envelope and pass \
             `crate::api::handlers::storage_err_message(&e)` (storage/IO) or \
             `crate::api::handlers::internal_err_message(\"Failed to …\", &e)` (a named \
             server-side operation) for the message. If the interpolated error is the \
             CALLER's own input, or the OPERATOR's own configuration on a route whose \
             job is reporting that configuration back, add it to `CLASSIFIED` with the \
             reason instead. Offending sites:\n{}",
            offenders.join("\n")
        );
    }

    /// #5685: a storage failure's status comes from its class. A handler that
    /// pairs `storage_err_message` with a hard-coded `500` answers a store
    /// that is down or full with a 500 instead of `503` + `Retry-After` /
    /// `507`; it must build the response with `storage_err_response` /
    /// `storage_err_plain`, or take the status from `storage_err_status`.
    #[test]
    fn no_handler_answers_a_storage_failure_with_a_hard_coded_500_5685() {
        let mut offenders: Vec<String> = Vec::new();
        let mut files = 0usize;
        for (path, src) in rust_sources() {
            if !path.to_string_lossy().contains("api/handlers") {
                continue;
            }
            files += 1;
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let tests = test_module_line_ranges(&src);
            let lines: Vec<&str> = src.lines().collect();
            for (index, line) in lines.iter().enumerate() {
                if !line.contains("storage_err_message(") || in_test_module(&tests, index + 1) {
                    continue;
                }
                let window = &lines[index.saturating_sub(3)..index];
                if window
                    .iter()
                    .any(|l| l.contains("StatusCode::INTERNAL_SERVER_ERROR"))
                {
                    offenders.push(format!("{name}:{}: {}", index + 1, line.trim()));
                }
            }
        }
        assert!(
            files > 30,
            "#5685: the handler scan found only {files} files"
        );
        assert!(
            offenders.is_empty(),
            "#5685: these sites answer a storage failure with a hard-coded 500; build \
             the response with `crate::api::handlers::storage_err_response` (or \
             `storage_err_plain`) so a store that is down answers 503 and a full one \
             507:\n{}",
            offenders.join("\n")
        );
    }

    #[test]
    fn storage_err_response_maps_the_class_and_keeps_the_envelope_5685() {
        use crate::storage::StorageFailure;
        use axum::http::{header, StatusCode};
        use axum::response::IntoResponse;
        for (raw, want, retry_after, message) in [
            (
                StorageFailure::Unavailable.tag("tcp connect error: connection refused"),
                StatusCode::SERVICE_UNAVAILABLE,
                true,
                crate::error::STORAGE_UNAVAILABLE_MESSAGE,
            ),
            (
                StorageFailure::Full.tag("<Error><Code>XMinioAdminBucketQuotaExceeded</Code>"),
                StatusCode::INSUFFICIENT_STORAGE,
                false,
                crate::error::STORAGE_FULL_MESSAGE,
            ),
            // The wording alone never picks a class: a key may say anything.
            (
                "Failed to write No space left on device/connection refused".to_string(),
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                "Storage operation failed",
            ),
        ] {
            assert_eq!(
                crate::api::handlers::storage_err_status(&raw),
                want,
                "{raw}"
            );
            let response = crate::api::handlers::storage_err_response(&raw, |status, text| {
                assert_eq!(text, message, "{raw}");
                (status, [("x-envelope", "kept")], text).into_response()
            });
            assert_eq!(response.status(), want, "{raw}");
            assert_eq!(response.headers()["x-envelope"], "kept");
            assert_eq!(
                response.headers().contains_key(header::RETRY_AFTER),
                retry_after,
                "{raw}"
            );
            assert_eq!(
                crate::api::handlers::storage_err_plain(&raw).status(),
                want,
                "{raw}"
            );
        }
    }

    #[test]
    fn the_gate_recognises_the_shape_it_guards_3667() {
        // The needle must match the exact source form the 39 sites used and
        // must not match a constant message or a server-side log that names
        // the operation, or the gate would be either blind or unusable.
        assert!(r#"format!("Database error: {}", e)"#.contains(DB_NEEDLE));
        assert!(r#"format!("Database error: {e}")"#.contains(DB_NEEDLE));
        assert!(!r#"("Database error", e)"#.contains(DB_NEEDLE));
        assert!(
            !r#"tracing::error!("Database error looking up package: {}", e)"#.contains(DB_NEEDLE)
        );
        // Prose describing the defect is not the defect.
        assert!(is_comment(
            r#"/// a plain-text "Database error: {e}" body"#,
            false
        ));
        assert!(!is_comment(
            r#"        format!("Database error: {}", e), // legacy"#,
            false
        ));
    }

    #[test]
    fn the_gate_recognises_the_storage_and_io_shapes_3718() {
        assert!(carries_a_needle(r#"    format!("Storage error: {}", e),"#));
        assert!(carries_a_needle(r#"    format!("Storage error: {e}"),"#));
        assert!(carries_a_needle(r#"    &format!("Storage error: {}", e),"#));
        assert!(carries_a_needle(r#"    format!("IO error: {e}"),"#));
        assert!(carries_a_needle(r#"    format!("I/O error: {}", e),"#));
        assert!(carries_a_needle(
            r#"    message: Some(format!("Storage path not accessible: {}", e)),"#
        ));
        assert!(carries_a_needle(
            r#"    message: Some(format!("Storage write failed: {e}")),"#
        ));
        // #3907's replacement names the step without interpolating.
        assert!(!carries_a_needle(
            r#"    Err(e) => unhealthy_filesystem_storage("Storage write failed", &e),"#
        ));
        // The sweep's own replacements must NOT read as offenders.
        assert!(!carries_a_needle(
            r#"    crate::api::handlers::storage_err_message(&e),"#
        ));
        assert!(!carries_a_needle(
            r#"    (StatusCode::OK, "I/O error").into_response()"#
        ));
    }

    #[test]
    fn the_gate_recognises_the_failed_to_shape_3718() {
        assert!(interpolates_a_failed_to_literal(
            r#"    format!("Failed to sign repomd.xml: {}", e),"#
        ));
        assert!(interpolates_a_failed_to_literal(
            r#"    format!("Failed to read staged provenance: {e}"),"#
        ));
        // The fixed text this sweep leaves behind is not a hit...
        assert!(!interpolates_a_failed_to_literal(
            r#"    internal_err_message("Failed to sign repomd.xml", &e),"#
        ));
        assert!(!interpolates_a_failed_to_literal(
            r#"    (StatusCode::INTERNAL_SERVER_ERROR, "Failed to load signing key")"#
        ));
        // ... and neither is a second literal on the same line that happens to
        // follow one.
        assert!(!interpolates_a_failed_to_literal(
            r#"    ("Failed to sign", "detail")"#
        ));
    }

    /// #3718: the `*`-leading-line heuristic the #3711 audit flagged. A
    /// dereferencing assignment is code, not prose, and the #3667 gate excused
    /// it — so a site written `*slot = format!("Storage error: {e}")` was
    /// invisible to the very gate that exists to catch it.
    #[test]
    fn the_comment_heuristic_does_not_excuse_a_deref_assignment_3718() {
        let code = r#"        *slot = format!("Storage error: {}", e);"#;
        assert!(carries_a_needle(code));
        assert!(
            !is_comment(code, false),
            "a `*`-leading assignment is code, not a comment continuation"
        );
        // Inside a `/* … */` the same shape IS prose and must stay excused.
        assert!(is_comment(r#"     * format!("Storage error: {e}")"#, true));
        assert!(is_comment("/* block opens", false));
        assert!(is_comment("/// doc comment", false));
        // And the block-comment tracker has to agree about where a block is.
        assert!(track_block_comment("    /* opens here", false));
        assert!(!track_block_comment("    closes here */", true));
        assert!(!track_block_comment("    /* one liner */", false));
        assert!(!track_block_comment("    let x = 1;", false));
        // A `/*` inside a string literal must NOT open a block: `swift.rs`
        // registers this route on line 42, and treating it as a comment
        // opener switched the gate off for the whole rest of the file — which
        // is how the first draft of this sweep passed with a reverted site.
        assert!(!track_block_comment(
            r#"            "/:repo_key/:scope/:name/*version_path","#,
            false
        ));
    }

    /// The classification list is part of the inventory, so it must not rot:
    /// every entry has to still match a real site. An entry whose site was
    /// fixed or renamed is a stale exemption, and a stale exemption is exactly
    /// how a real offender gets waved through later.
    #[test]
    fn every_classified_exemption_still_matches_a_live_site_3718() {
        let mut unmatched: Vec<String> = Vec::new();
        let sources: Vec<(String, String)> = rust_sources()
            .into_iter()
            .filter(|(path, _)| path.to_string_lossy().contains("api/handlers"))
            .map(|(path, src)| {
                (
                    path.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string(),
                    src,
                )
            })
            .collect();

        for (file, message, reason) in CLASSIFIED {
            let matched = sources.iter().any(|(name, src)| {
                name == file
                    && src
                        .lines()
                        .any(|line| carries_a_needle(line) && line.contains(message))
            });
            if !matched {
                unmatched.push(format!("{file}: {message:?} ({reason})"));
            }
        }

        assert!(
            unmatched.is_empty(),
            "#3718: these `CLASSIFIED` exemptions no longer match any site. Delete \
             them — a stale exemption silently excuses the next site that reuses the \
             wording:\n{}",
            unmatched.join("\n")
        );
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod replication_peer_identity_gate_5455 {
    // -----------------------------------------------------------------------
    // #5455: every replication exemption goes through one decision.
    //
    // The replication header is client-set. "A service account plus the
    // header" was once read as a peer on the chunked, raw, multipart, delete
    // and immutability paths, each with its own copy of the rule, and the
    // copies drifted (#5368 narrowed the MCP one only). The exemptions now
    // call `trusted_peer_replication` / `trusted_peer_replication_marked`;
    // this gate pins every exemption site to them and every remaining raw
    // use of the marker to the routing-only sites below.
    // -----------------------------------------------------------------------
    use super::like_pattern_escape_class_tests::{rust_sources, test_module_line_ranges};

    /// Production uses of the raw marker, `is_replication_request(..)`, per
    /// file: all are routing (sync-loop suppression, the OCI replication
    /// routes' entry check, the Maven plugin-prefix merge, the chunked
    /// commit's marker that feeds `trusted_peer_replication_marked`). A new
    /// use that would grant an exemption must call the helper instead; a
    /// genuinely routing-only one is added here.
    const RAW_MARKER_SITES: &[(&str, usize)] = &[
        ("api/handlers/mod.rs", 2),
        ("api/handlers/debian.rs", 1),
        ("api/handlers/goproxy.rs", 1),
        ("api/handlers/incus.rs", 2),
        ("api/handlers/maven.rs", 2),
        ("api/handlers/npm.rs", 1),
        ("api/handlers/oci_v2.rs", 1),
        ("api/handlers/pypi.rs", 1),
        ("api/handlers/repositories.rs", 2),
        ("api/handlers/upload.rs", 1),
    ];

    /// `(file, fn)` of every replication exemption: each must decide through
    /// the shared helper, directly or through `mcp_generic_mutation_refusal`
    /// (itself pinned here). `delete_artifact_if`'s immutability guard needs
    /// none: the helper implies an admin, who is exempt anyway.
    const EXEMPTION_SITES: &[(&str, &str)] = &[
        ("api/handlers/upload.rs", "create_session"),
        ("api/handlers/upload.rs", "complete_session_commit"),
        (
            "api/handlers/repositories.rs",
            "persist_generic_staged_upload",
        ),
        (
            "api/handlers/repositories.rs",
            "mcp_generic_mutation_refusal",
        ),
        ("api/handlers/repositories.rs", "delete_artifact_if"),
    ];

    fn relative(path: &std::path::Path) -> String {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        path.strip_prefix(&src)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    }

    /// Non-comment production lines (1-based number, text) of `src`.
    fn production_lines(src: &str) -> Vec<(usize, &str)> {
        let tests = test_module_line_ranges(src);
        src.lines()
            .enumerate()
            .map(|(i, line)| (i + 1, line))
            .filter(|(n, line)| {
                !tests.iter().any(|(from, to)| n >= from && n <= to)
                    && !line.trim_start().starts_with("//")
            })
            .collect()
    }

    /// The body of the top-level `fn name(` in `src`, up to its closing
    /// brace at column 0.
    fn fn_body<'a>(src: &'a str, name: &str) -> Option<&'a str> {
        let at = [format!("async fn {name}("), format!("fn {name}(")]
            .iter()
            .find_map(|needle| src.find(needle.as_str()))?;
        let end = src[at..].find("\n}\n").map(|e| at + e).unwrap_or(src.len());
        Some(&src[at..end])
    }

    #[test]
    fn raw_replication_marker_is_routing_only() {
        let mut seen = std::collections::BTreeMap::<String, usize>::new();
        for (path, src) in rust_sources() {
            let file = relative(&path);
            for (_, line) in production_lines(&src) {
                if line.contains("is_replication_request(")
                    && !line.contains("fn is_replication_request(")
                {
                    *seen.entry(file.clone()).or_default() += 1;
                }
            }
        }
        let expected: std::collections::BTreeMap<String, usize> = RAW_MARKER_SITES
            .iter()
            .map(|(f, n)| (f.to_string(), *n))
            .collect();
        assert_eq!(
            seen, expected,
            "#5455: a raw `is_replication_request` use changed. The header is \
             client-set; an exemption must decide through \
             `trusted_peer_replication`, and a routing-only use is listed in \
             RAW_MARKER_SITES"
        );
    }

    #[test]
    fn no_replication_decision_trusts_a_service_account() {
        let mut offenders = Vec::new();
        for (path, src) in rust_sources() {
            let file = relative(&path);
            for (n, line) in production_lines(&src) {
                let lower = line.to_ascii_lowercase();
                let retired = line.contains("replication_exemption_trusted")
                    || line.contains("mcp_replication_trusted");
                if retired || (lower.contains("replication") && line.contains("is_service_account"))
                {
                    offenders.push(format!("{file}:{n}: {}", line.trim()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "#5455: a service account (or a retired per-path rule) decides a \
             replication exemption; use `trusted_peer_replication`:\n{}",
            offenders.join("\n")
        );
    }

    #[test]
    fn ignored_header_warning_is_throttled() {
        use super::throttled_warn_due as due;
        assert!(due(i64::MIN, 0, 60), "the first one is written");
        assert!(!due(1_000, 1_059, 60));
        assert!(due(1_000, 1_060, 60));
        // A non-admin marked request is still refused while the warning is
        // being throttled.
        let writer = crate::api::middleware::auth::AuthExtension {
            is_service_account: true,
            ..Default::default()
        };
        assert!(!super::trusted_peer_replication_marked(&writer, true));
        assert!(!super::trusted_peer_replication_marked(&writer, true));
    }

    #[test]
    fn every_exemption_site_uses_the_shared_decision() {
        let sources: std::collections::BTreeMap<String, String> = rust_sources()
            .into_iter()
            .map(|(path, src)| (relative(&path), src))
            .collect();
        for (file, name) in EXEMPTION_SITES {
            let src = sources
                .get(*file)
                .unwrap_or_else(|| panic!("{file} not found"));
            let body = fn_body(src, name).unwrap_or_else(|| panic!("{file}: fn {name} not found"));
            assert!(
                body.contains("trusted_peer_replication(")
                    || body.contains("trusted_peer_replication_marked(")
                    || body.contains("mcp_generic_mutation_refusal("),
                "#5455: {file}::{name} must decide its replication exemption \
                 through `trusted_peer_replication`"
            );
        }
        let helper = fn_body(
            &sources["api/handlers/mod.rs"],
            "trusted_peer_replication_marked",
        )
        .expect("the shared decision");
        assert!(
            !helper.contains("is_service_account"),
            "#5455: a service account is not a peer identity"
        );
    }
}

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod csrf_router_tests;

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod basic_csrf_router_tests;
