//! The per-object publish lock shared by hosted format handlers whose storage
//! key is derived from the artifact path (#4837, #4892, #5399, #6972).
//!
//! Every publish of one coordinate writes the same object. Without a lock that
//! covers the storage write, a request that loses the `artifacts` row insert
//! has already replaced the winner's bytes, and the committed row then names
//! bytes that are not in storage. [`LockedPublish`] is the protocol against
//! that. It takes [`lock_publish_key`] inside the publishing transaction,
//! decides about the rows at its paths under the lock, writes, inserts and
//! commits while holding it, and removes what a failed publish wrote.
//!
//! What it guarantees, however the publish ends:
//!
//! * No row, live or trashed, names bytes that are not in storage. A row that
//!   gives way but names the key with other bytes is purged, and the purge is
//!   committed, before those bytes are overwritten. A failed publish keeps
//!   its objects when any row names one of them.
//! * A deleted release takes only its own bytes back, also when nothing but its
//!   entry in [`release_ledger`] is left of it. A publish here never has to
//!   write such an entry: the row of a release is deleted only in the
//!   transaction that inserts the same bytes again, and a row whose purge is
//!   committed on its own is not a release.
//! * A format whose clients match a release by name and version has it once,
//!   whatever path each spelling gives it ([`PublishRules::unique`]).
//! * The lock covers the whole storage call, also when the request is dropped
//!   while the call is running (a client that disconnects).
//! * One pooled connection at a time. A second one checked out while the
//!   transaction is open would let N publishes wait for each other's. All
//!   publishes together hold at most half of the pool
//!   ([`AppState::publish_slots`](crate::api::AppState::publish_slots)).
//! * A bounded wait, for one of those connections and for each lock
//!   ([`PUBLISH_LOCK_WAIT`]). A server setting that ends idle or long
//!   transactions does not end a publish during its storage call.
//! * During a storage call it holds only its publish locks and a key-share
//!   lock on the rows it found, never a row other publishes into the
//!   repository need (the quota ledger, an RPM or Conda index's dirty mark).
//!
//! Not covered:
//!
//! * A database session that ends during a storage call for another reason (a
//!   failover, a terminated backend) lets go of the lock while the write still
//!   runs.
//! * A promotion looks for the version at another path before it takes its lock,
//!   not under it. A promotion and a publish, or two promotions, of two
//!   spellings of one version at the same moment can both land.
//! * A row that stays is rewritten in place: a live one
//!   ([`PublishRules::rewriting_live`], a Maven snapshot deployed again) or a
//!   trashed one ([`TrashedRow::Stays`], a deleted Maven plugin-prefix document
//!   deployed again). If that publish fails after its write, the row names the
//!   old bytes until the next deploy.
//! * A promoted copy on a shared backend names the key of its source, so a
//!   publish of other bytes into the source ([`PublishRules::own_keys`]) changes
//!   the copy's bytes too.
//! * A storage GC delete of the key that was claimed before the publish took
//!   its lock may still run after the write. Only uploads under
//!   content-addressed keys ask for one (`guard_cas_key_for_commit`).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinHandle;
use tracing::warn;
use uuid::Uuid;

use super::proxy_helpers::{self, NewArtifact, RepoInfo};
use super::repositories::StagedWrite;
use super::{VersionIdentity, VersionTaken};
use crate::api::SharedState;
use crate::error::AppError;
use crate::models::repository::{Repository, RepositoryFormat};
use crate::services::artifact_service::guard_foreign_storage_key_for_backend;
use crate::services::{cache_classifier, cluster_lock, release_ledger};
use crate::storage::{StorageBackend, StorageLocation};

/// Lock-name namespace of the hosted Maven publish (#4837).
pub(crate) const MAVEN_PUBLISH_LOCK_NAMESPACE: &str = "maven-publish";

/// Lock-name namespace of the hosted npm publish (#5399).
pub(crate) const NPM_PUBLISH_LOCK_NAMESPACE: &str = "npm-publish";

/// Lock-name namespace of the hosted Cargo publish (GHSA-2mmv-j8j3-cg5p).
pub(crate) const CARGO_PUBLISH_LOCK_NAMESPACE: &str = "cargo-publish";

/// Lock-name namespace of every format without one of its own, for hosted
/// publishes and promotion copies alike (GHSA-6vhh-x2pp-j3q8, #6972). The
/// value dates from when only promotion copies took it; it stays, because
/// replicas of an earlier version lock under it.
pub(crate) const SHARED_PUBLISH_LOCK_NAMESPACE: &str = "promotion-copy";

/// The namespace under which a write into a repository of `format` takes
/// [`lock_publish_key`]: that of the handler serving the format
/// (`handler_key()`), so a promotion copy and a hosted publish of one object
/// serialise.
pub(crate) fn publish_lock_namespace(format: &RepositoryFormat) -> &'static str {
    match format.handler_key() {
        "maven" => MAVEN_PUBLISH_LOCK_NAMESPACE,
        "npm" => NPM_PUBLISH_LOCK_NAMESPACE,
        "cargo" => CARGO_PUBLISH_LOCK_NAMESPACE,
        _ => SHARED_PUBLISH_LOCK_NAMESPACE,
    }
}

/// How long a publish, a promotion or a cleanup waits for one publish lock, and
/// a publish for one of
/// [`AppState::publish_slots`](crate::api::AppState::publish_slots) before
/// that. The holder keeps the lock, the slot and a pooled connection for its
/// whole write, so an unbounded wait would let requests for one object park the
/// pool, and those behind them pile up.
pub(crate) const PUBLISH_LOCK_WAIT: Duration = Duration::from_secs(10);

/// The message of the 503 that a publish or a promotion answers when it has
/// waited [`PUBLISH_LOCK_WAIT`] for a lock.
pub(crate) const PUBLISH_BUSY_MESSAGE: &str =
    "Another promotion or publish of this artifact is in progress, retry shortly";

/// The message of the 503 that a publish answers when it has waited
/// [`PUBLISH_LOCK_WAIT`] for a slot.
pub(crate) const PUBLISH_SLOTS_BUSY_MESSAGE: &str =
    "Too many publishes are in progress, retry shortly";

/// Take the transaction-scoped advisory lock that serialises every decision
/// about the object at one storage key.
///
/// `namespace` keeps the lock names of different handlers apart. The name is
/// the physical object: backend plus key, plus the repository id on
/// repo-isolated backends (filesystem), where the same key string in two
/// repositories names two different objects. A hash collision between two
/// names only serialises two unrelated publishes; it never lets two holders
/// of one name overlap.
pub(crate) async fn lock_publish_key(
    conn: &mut PgConnection,
    namespace: &str,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<(), sqlx::Error> {
    let scope = if crate::storage::registry::backend_is_repo_isolated(storage_backend) {
        repository_id.to_string()
    } else {
        String::new()
    };
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "{namespace}\u{1f}{storage_backend}\u{1f}{scope}\u{1f}{storage_key}"
        ))
        .execute(conn)
        .await?;
    Ok(())
}

/// Take the locks of one publish: `identity` first, then [`lock_publish_key`]
/// for every key, in one global order so that two publishes sharing more than
/// one lock cannot deadlock. Waits at most `wait` for each of them, then gives
/// up with a 503 ([`PUBLISH_BUSY_MESSAGE`]).
pub(crate) async fn lock_publish<'k>(
    conn: &mut PgConnection,
    repo: &PublishRepo,
    identity: Option<&PublishIdentity<'_>>,
    keys: impl IntoIterator<Item = &'k str>,
    wait: Duration,
) -> crate::error::Result<()> {
    let keys: std::collections::BTreeSet<&str> = keys.into_iter().collect();
    let locked: Result<(), sqlx::Error> = async {
        // The session is idle while a file is stored. If the server ended it for
        // that, the locks would go while the write still runs. PostgreSQL has
        // `transaction_timeout` since version 17.
        let (previous_wait, _, _): (String, String, Option<String>) = sqlx::query_as(
            "SELECT current_setting('lock_timeout'), \
                 set_config('idle_in_transaction_session_timeout', '0', true), \
                 CASE WHEN current_setting('transaction_timeout', true) IS NOT NULL \
                      THEN set_config('transaction_timeout', '0', true) END",
        )
        .fetch_one(&mut *conn)
        .await?;
        set_lock_wait(&mut *conn, &cluster_lock::lock_timeout_setting(wait)).await?;
        if let Some(identity) = identity {
            identity.lock(&mut *conn, repo).await?;
        }
        for key in keys {
            let backend = &repo.location.backend;
            lock_publish_key(&mut *conn, repo.namespace, repo.id, backend, key).await?;
        }
        // The statements that follow wait as they did before.
        set_lock_wait(&mut *conn, &previous_wait).await
    }
    .await;
    locked.map_err(|e| {
        if cluster_lock::is_wait_expired(&e) {
            AppError::ServiceUnavailable(PUBLISH_BUSY_MESSAGE.to_string())
        } else {
            AppError::from(e)
        }
    })
}

/// Set the transaction's `lock_timeout`.
async fn set_lock_wait(conn: &mut PgConnection, wait: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(wait)
        .execute(conn)
        .await?;
    Ok(())
}

/// The repository a publish writes into.
#[derive(Clone)]
pub(crate) struct PublishRepo {
    pub id: Uuid,
    pub location: StorageLocation,
    /// [`publish_lock_namespace`] of the repository's format.
    pub namespace: &'static str,
}

impl From<&RepoInfo> for PublishRepo {
    fn from(repo: &RepoInfo) -> Self {
        let format = crate::services::repository_service::parse_format_str(&repo.format);
        Self {
            id: repo.id,
            location: repo.storage_location(),
            namespace: format
                .as_ref()
                .map_or(SHARED_PUBLISH_LOCK_NAMESPACE, publish_lock_namespace),
        }
    }
}

impl From<&Repository> for PublishRepo {
    fn from(repo: &Repository) -> Self {
        Self {
            id: repo.id,
            location: repo.storage_location(),
            namespace: publish_lock_namespace(&repo.format),
        }
    }
}

/// One object a publish writes, and the path of the row that will name it.
#[derive(Clone, Copy)]
pub(crate) struct PublishTarget<'a> {
    /// `None` for an object that no row names (a sidecar of the artifact).
    pub path: Option<&'a str>,
    pub storage_key: &'a str,
    pub checksum_sha256: &'a str,
    pub size_bytes: i64,
}

impl<'a> From<&NewArtifact<'a>> for PublishTarget<'a> {
    fn from(art: &NewArtifact<'a>) -> Self {
        Self {
            path: Some(art.path),
            storage_key: art.storage_key,
            checksum_sha256: art.checksum_sha256,
            size_bytes: art.size_bytes,
        }
    }
}

/// Which bytes may replace a trashed row at the path of a publish, or that it
/// stays.
#[derive(Clone, Copy)]
pub(crate) enum TrashedRow<'a> {
    /// Its own bytes only when it is a release of the format
    /// ([`release_ledger::is_release_row`]), any bytes otherwise.
    Released(&'a RepositoryFormat),
    /// Its own bytes only: every file of the format is a release.
    SameBytes,
    /// It stays, and the handler's own upsert revives it, so it keeps its id and
    /// an administrator's hold ([`LockedPublish::admit_row`]).
    Stays,
}

impl TrashedRow<'_> {
    fn refuses_other_bytes(self, path: &str, version: Option<&str>) -> bool {
        match self {
            Self::Released(format) => release_ledger::is_release_row(format, path, version),
            Self::SameBytes => true,
            Self::Stays => false,
        }
    }

    /// Whether a deleted release can still be reserved at `path` when no row is
    /// left there.
    fn may_be_reserved(self, path: &str) -> bool {
        match self {
            Self::Released(format) => !cache_classifier::is_explicitly_mutable_index(format, path),
            Self::SameBytes => true,
            Self::Stays => false,
        }
    }
}

/// The name and version of a format that has one version once even at another
/// path, which the key locks do not see.
#[derive(Clone, Copy)]
pub(crate) struct PublishIdentity<'a> {
    pub name: &'a str,
    pub version: &'a str,
    /// How the format's clients match a release: every spelling of it is this
    /// version, and a trashed or reserved one keeps it taken. `None` compares
    /// both as they are written, with live rows only.
    pub release: Option<VersionIdentity>,
}

impl PublishIdentity<'_> {
    /// Serialise the publishes of this version. The name is folded in SQL, by
    /// the same `LOWER` that [`super::version_taken_at_other_path`] compares
    /// with.
    async fn lock(&self, conn: &mut PgConnection, repo: &PublishRepo) -> Result<(), sqlx::Error> {
        let version = self.release.map(|identity| identity.key(self.version));
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31), \
                 $1::text, 'identity', $2::text, \
                 CASE WHEN $5 THEN LOWER($3::text) ELSE $3::text END, $4::text), 0))",
        )
        .bind(repo.namespace)
        .bind(repo.id.to_string())
        .bind(self.name)
        .bind(version.as_deref().unwrap_or(self.version))
        .bind(self.release.is_some())
        .execute(conn)
        .await?;
        Ok(())
    }

    /// What already has this version, beside the row at `path`, the publish's
    /// own.
    async fn taken(
        &self,
        conn: &mut PgConnection,
        repository_id: Uuid,
        path: &str,
    ) -> Result<Option<VersionTaken>, sqlx::Error> {
        if let Some(identity) = self.release {
            let release = (self.name, self.version, path);
            return super::version_taken_at_other_path(conn, repository_id, release, identity)
                .await;
        }
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM artifacts WHERE repository_id = $1 \
                 AND name = $2 AND version = $3 AND is_deleted = false)",
        )
        .bind(repository_id)
        .bind(self.name)
        .bind(self.version)
        .fetch_one(conn)
        .await?;
        Ok(live.then_some(VersionTaken::Live))
    }
}

/// What becomes of a live row at the path of a publish.
#[derive(Clone, Copy, PartialEq)]
enum LiveRow {
    /// The path is taken: the format's own 409.
    Taken,
    /// It is replaced, as a trashed row is.
    GivesWay,
    /// It stays, and the handler's own upsert rewrites it.
    Stays,
}

/// How a format decides about the rows a publish finds at its paths, and what
/// it answers when the publish fails.
pub(crate) struct PublishRules<'a> {
    trashed: TrashedRow<'a>,
    live: LiveRow,
    own_keys: bool,
    identity: Option<PublishIdentity<'a>>,
    taken: Box<dyn Fn() -> Response + Send + Sync + 'a>,
    storage_error: Option<fn(AppError) -> Response>,
    db_error: Option<fn(&dyn std::fmt::Display) -> Response>,
}

impl<'a> PublishRules<'a> {
    /// `taken` is the format's own 409 for a coordinate that is published.
    pub(crate) fn new(
        trashed: TrashedRow<'a>,
        taken: impl Fn() -> Response + Send + Sync + 'a,
    ) -> Self {
        Self {
            trashed,
            live: LiveRow::Taken,
            own_keys: false,
            identity: None,
            taken: Box::new(taken),
            storage_error: None,
            db_error: None,
        }
    }

    /// A live row gives way as a trashed one does, for a format whose client
    /// uploads a published file again.
    pub(crate) fn replacing_live(mut self) -> Self {
        self.live = LiveRow::GivesWay;
        self
    }

    /// A live row stays and keeps its id: the handler rewrites it with an
    /// upsert of its own ([`LockedPublish::admit_row`]).
    pub(crate) fn rewriting_live(mut self) -> Self {
        self.live = LiveRow::Stays;
        self
    }

    /// No other repository publishes to the keys: they contain this one's id, or
    /// the handler has found that they are its own. A row of another repository
    /// that names one is then a promoted copy, which on a shared backend keeps
    /// the key of its source, and does not make the key that repository's.
    pub(crate) fn own_keys(mut self) -> Self {
        self.own_keys = true;
        self
    }

    /// Refuse a version that `identity` finds taken at any path.
    pub(crate) fn unique(mut self, identity: PublishIdentity<'a>) -> Self {
        self.identity = Some(identity);
        self
    }

    /// The format's own answer to a storage write that failed, for one that
    /// never used the shared write helpers ([`Self::refused_write`]).
    pub(crate) fn storage_errors(mut self, answer: fn(AppError) -> Response) -> Self {
        self.storage_error = Some(answer);
        self
    }

    /// The format's own answer to a statement that failed, for one whose
    /// protocol defines the error body.
    pub(crate) fn db_errors(mut self, answer: fn(&dyn std::fmt::Display) -> Response) -> Self {
        self.db_error = Some(answer);
        self
    }

    /// Whether `row` stays, for the handler's own upsert to rewrite.
    fn keeps(&self, row: &RowAtPath) -> bool {
        if row.is_deleted {
            matches!(self.trashed, TrashedRow::Stays)
        } else {
            self.live == LiveRow::Stays
        }
    }

    /// Refuse a key that a row of another repository names, unless the keys are
    /// this one's ([`Self::own_keys`]).
    async fn refuse_foreign_key(
        &self,
        db: impl sqlx::PgExecutor<'_>,
        repo: &PublishRepo,
        storage_key: &str,
    ) -> Result<(), Response> {
        if self.own_keys {
            return Ok(());
        }
        let backend = &repo.location.backend;
        guard_foreign_storage_key_for_backend(db, repo.id, backend, storage_key)
            .await
            .map_err(IntoResponse::into_response)
    }

    /// The answer to a storage write that failed. Without one of its own a
    /// format answers as the shared write helper for its kind of body does:
    /// [`proxy_helpers::put_artifact_bytes`] falls back to JSON,
    /// [`proxy_helpers::put_staged_body`] to plain text.
    fn refused_write(&self, buffered: bool, e: AppError) -> Response {
        if let Some(answer) = self.storage_error {
            return answer(e);
        }
        super::upload_body::storage_failure_response(&e).unwrap_or_else(|| {
            if buffered {
                proxy_helpers::internal_error("Storage", e)
            } else {
                super::storage_err_plain(&e)
            }
        })
    }

    /// The answer to a statement that failed, `shared` without one of the
    /// format's own.
    fn failed_statement<E: std::fmt::Display>(&self, e: E, shared: fn(E) -> Response) -> Response {
        match self.db_error {
            Some(answer) => answer(&e),
            None => shared(e),
        }
    }
}

/// The row at the path of a publish, live or trashed.
#[derive(sqlx::FromRow)]
struct RowAtPath {
    id: Uuid,
    is_deleted: bool,
    storage_key: String,
    checksum_sha256: String,
    version: Option<String>,
}

/// Read the row at `path` and keep it from being collected, purged or restored
/// until the transaction ends: all three take it `FOR UPDATE`. A storage GC
/// that claimed a row the publish is about to replace would delete the object
/// the publish has just written under the same key.
///
/// One query for both states. Between two, a restore could turn the trashed
/// row into a live one that neither query saw.
async fn row_at_path(
    conn: &mut PgConnection,
    repository_id: Uuid,
    path: &str,
) -> Result<Option<RowAtPath>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, is_deleted, storage_key, checksum_sha256, version \
         FROM artifacts WHERE repository_id = $1 AND path = $2 FOR KEY SHARE",
    )
    .bind(repository_id)
    .bind(path)
    .fetch_optional(conn)
    .await
}

/// Delete a row that gives way. No effect on a trashed row that was restored
/// meanwhile, unless live rows give way too.
async fn delete_row(conn: &mut PgConnection, id: Uuid, live: LiveRow) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM artifacts WHERE id = $1 AND (is_deleted OR $2)")
        .bind(id)
        .bind(live == LiveRow::GivesWay)
        .execute(conn)
        .await?;
    Ok(())
}

/// The rows that give way to a publish.
#[derive(Default)]
struct GivesWay {
    /// Rows whose object the write leaves as it is, by path. They are deleted
    /// right before the insert, so a rollback brings them back intact.
    superseded: Vec<(String, Uuid)>,
    /// Rows whose object the write replaces with other bytes, by storage key.
    overwritten: Vec<(String, Uuid)>,
}

/// Decide about every row at the paths of a publish, and about the version it
/// publishes, under its locks.
#[allow(clippy::result_large_err)]
async fn decide(
    conn: &mut PgConnection,
    repo: &PublishRepo,
    rules: &PublishRules<'_>,
    targets: &[PublishTarget<'_>],
) -> Result<GivesWay, Response> {
    let mut gives_way = GivesWay::default();
    for target in targets {
        if let Some(path) = target.path {
            let row = row_at_path(conn, repo.id, path)
                .await
                .map_err(|e| rules.failed_statement(e, db_error))?;
            match row {
                Some(row) if rules.keeps(&row) => {}
                Some(row) => {
                    if !row.is_deleted && rules.live == LiveRow::Taken {
                        return Err((rules.taken)());
                    }
                    let same_bytes = row
                        .checksum_sha256
                        .trim()
                        .eq_ignore_ascii_case(target.checksum_sha256);
                    let version = row.version.as_deref();
                    if !same_bytes && rules.trashed.refuses_other_bytes(path, version) {
                        return Err(super::release_is_immutable().into_response());
                    }
                    if row.storage_key == target.storage_key && !same_bytes {
                        gives_way.overwritten.push((row.storage_key, row.id));
                    } else {
                        gives_way.superseded.push((path.to_string(), row.id));
                    }
                }
                None if rules.trashed.may_be_reserved(path) => {
                    let checksum = target.checksum_sha256;
                    release_ledger::refuse_other_bytes(&mut *conn, repo.id, path, checksum)
                        .await
                        .map_err(IntoResponse::into_response)?;
                }
                None => {}
            }
        }
        // The unlocked look came before the lock wait; another repository may
        // have published the key since.
        rules
            .refuse_foreign_key(&mut *conn, repo, target.storage_key)
            .await?;
    }
    // After the rows at the publish's own paths, whose answer comes first.
    if let Some(identity) = &rules.identity {
        let path = targets.iter().find_map(|target| target.path);
        let taken = identity
            .taken(conn, repo.id, path.unwrap_or_default())
            .await
            .map_err(|e| rules.failed_statement(e, db_error))?;
        if let Some(taken) = taken {
            return Err(match taken.refusal() {
                Some(refusal) => refusal.into_response(),
                None => (rules.taken)(),
            });
        }
    }
    Ok(gives_way)
}

/// How often a publish starts over because it had to purge a row first. Once is
/// normal; more takes another writer trashing rows at the same path each time.
const CLAIM_ATTEMPTS: usize = 5;

/// What a storage call gives back: the transaction whose locks cover it, and
/// how the call ended.
type StorageCall = (Transaction<'static, Postgres>, crate::error::Result<()>);

/// A hosted publish that holds the publish lock of every key it writes, from
/// the decision about the rows at its paths until its own rows are committed
/// or its objects are gone.
///
/// [`Self::begin`], then [`Self::put`] for every object, then
/// [`Self::insert_published`] for every row (or [`Self::admit_row`] and an
/// insert of the handler's own on [`Self::tx`]), then [`Self::finish`] with
/// the outcome. Dropped without `finish` it rolls back and cleans up in the
/// background.
#[must_use = "a publish commits or cleans up in `finish`"]
pub(crate) struct LockedPublish<'a> {
    db: PgPool,
    storage: Arc<dyn StorageBackend>,
    repo: PublishRepo,
    rules: PublishRules<'a>,
    lock_wait: Duration,
    /// One of `AppState::publish_slots`, for as long as this publish has a
    /// connection.
    slot: Option<OwnedSemaphorePermit>,
    /// `None` while a storage call has it, and after a commit or rollback.
    tx: Option<Transaction<'static, Postgres>>,
    storage_call: Option<JoinHandle<StorageCall>>,
    /// The keys [`Self::put`] may write: the locked ones, until the first row
    /// is inserted.
    writable: Vec<String>,
    superseded: Vec<(String, Uuid)>,
    /// Keys whose object must go if this publish fails and no row names it:
    /// the ones it wrote, or whose row it purged.
    objects: Vec<String>,
}

#[allow(clippy::result_large_err)]
impl<'a> LockedPublish<'a> {
    /// Refuse what an unlocked look already rules out (quota, a key another
    /// repository owns), then open the publishing transaction, take the locks
    /// of `targets` and decide about the rows at their paths.
    ///
    /// Open a staged body ([`GenericStagedBody::prepare_write`]) before this.
    ///
    /// [`GenericStagedBody::prepare_write`]: super::repositories::GenericStagedBody::prepare_write
    pub(crate) async fn begin(
        state: &SharedState,
        repo: impl Into<PublishRepo>,
        rules: PublishRules<'a>,
        targets: &[PublishTarget<'_>],
    ) -> Result<Self, Response> {
        Self::begin_waiting(state, repo.into(), rules, targets, PUBLISH_LOCK_WAIT).await
    }

    /// [`Self::begin`] with the wait for a slot and for each lock as a
    /// parameter.
    async fn begin_waiting(
        state: &SharedState,
        repo: PublishRepo,
        rules: PublishRules<'a>,
        targets: &[PublishTarget<'_>],
        lock_wait: Duration,
    ) -> Result<Self, Response> {
        use super::publish_quota::{preflight_publish_quota, PublishAt};
        for target in targets {
            let at = match target.path {
                Some(path) => PublishAt::Path(path),
                None => PublishAt::StorageKey(target.storage_key),
            };
            preflight_publish_quota(&state.db, repo.id, at, target.size_bytes).await?;
            rules
                .refuse_foreign_key(&state.db, &repo, target.storage_key)
                .await?;
        }
        let storage = state
            .storage_for_repo(&repo.location)
            .map_err(IntoResponse::into_response)?;
        let slot = state.publish_slots.clone().acquire_owned();
        let slot = tokio::time::timeout(lock_wait, slot).await.map_err(|_| {
            AppError::ServiceUnavailable(PUBLISH_SLOTS_BUSY_MESSAGE.to_string()).into_response()
        })?;
        let slot = slot.map_err(|e| AppError::Internal(e.to_string()).into_response())?;
        let mut publish = Self {
            db: state.db.clone(),
            storage,
            repo,
            rules,
            lock_wait,
            slot: Some(slot),
            tx: None,
            storage_call: None,
            writable: Vec::new(),
            superseded: Vec::new(),
            objects: Vec::new(),
        };
        match publish.claim(targets).await {
            Ok(()) => Ok(publish),
            // A purge may already be committed: its object goes too.
            Err(refusal) => publish.finish(Err(refusal)).await,
        }
    }

    async fn claim(&mut self, targets: &[PublishTarget<'_>]) -> Result<(), Response> {
        for _ in 0..CLAIM_ATTEMPTS {
            let tx = self.db.begin().await;
            let tx = tx.map_err(|e| self.rules.failed_statement(e, db_error))?;
            let tx = self.tx.insert(tx);
            let identity = self.rules.identity.as_ref();
            let keys = targets.iter().map(|target| target.storage_key);
            lock_publish(tx, &self.repo, identity, keys, self.lock_wait)
                .await
                .map_err(IntoResponse::into_response)?;
            let gives_way = decide(tx, &self.repo, &self.rules, targets).await?;
            if gives_way.overwritten.is_empty() {
                self.superseded = gives_way.superseded;
                self.writable = targets.iter().map(|t| t.storage_key.to_string()).collect();
                return Ok(());
            }
            // Committed before the write: a publish that fails after its write
            // would otherwise roll back to a row whose bytes are gone. The
            // commit drops the locks, so everything is decided again.
            for (storage_key, id) in gives_way.overwritten {
                self.objects.push(storage_key);
                delete_row(tx, id, self.rules.live)
                    .await
                    .map_err(|e| self.rules.failed_statement(e, db_error))?;
            }
            self.commit().await?;
        }
        Err(AppError::ServiceUnavailable(
            "The coordinate is being changed by other requests; retry the publish".to_string(),
        )
        .into_response())
    }

    /// Write `body` to `storage_key`, one of the keys `begin` locked. Write
    /// every object before the first row: the rows take locks that every
    /// publish into the repository needs.
    pub(crate) async fn put(
        &mut self,
        storage_key: &str,
        body: StagedWrite,
    ) -> Result<(), Response> {
        debug_assert!(
            self.writable.iter().any(|key| key == storage_key),
            "{storage_key} is not locked, or a row was inserted before it was written"
        );
        let tx = self.tx.take().ok_or_else(transaction_lost)?;
        let buffered = matches!(body, StagedWrite::Bytes(_));
        // Recorded first: a write that reports a failure may still have landed.
        self.objects.push(storage_key.to_string());
        let (storage, storage_key) = (self.storage.clone(), storage_key.to_string());
        // Kept in `self` while it runs, for `drop` to wait for.
        let call = self.storage_call.insert(detached(async move {
            let written = body.write(storage.as_ref(), &storage_key).await;
            (tx, written)
        }));
        let ended = call.await;
        self.storage_call = None;
        let (tx, written) = ended.map_err(|e| {
            AppError::Internal(format!("storage write of a publish failed: {e}")).into_response()
        })?;
        self.tx = Some(tx);
        written.map_err(|e| self.rules.refused_write(buffered, e))
    }

    /// [`Self::put`] for a body that is in memory as a whole. Under a name of
    /// its own so that `tests/streaming_invariant.rs` sees every caller.
    pub(crate) async fn put_bytes(
        &mut self,
        storage_key: &str,
        body: Bytes,
    ) -> Result<(), Response> {
        self.put(storage_key, StagedWrite::Bytes(body)).await
    }

    /// The publishing transaction, for the rows a format writes beside the
    /// artifact's own.
    pub(crate) fn tx(&mut self) -> Result<&mut Transaction<'static, Postgres>, Response> {
        self.tx.as_mut().ok_or_else(transaction_lost)
    }

    /// Insert the row of an object this publish wrote: quota admission before
    /// it, the upload hold after it. Returns the row's id.
    pub(crate) async fn insert_published(
        &mut self,
        art: NewArtifact<'_>,
    ) -> Result<Uuid, Response> {
        let id = self.insert_published_unheld(art).await?;
        let repository_id = self.repo.id;
        crate::services::quarantine_service::apply_upload_hold_hosted(
            self.tx()?,
            repository_id,
            id,
        )
        .await
        .map_err(|e| self.rules.failed_statement(e, IntoResponse::into_response))?;
        Ok(id)
    }

    /// [`Self::insert_published`] for a format that writes the upload hold
    /// itself, in this transaction.
    pub(crate) async fn insert_published_unheld(
        &mut self,
        art: NewArtifact<'_>,
    ) -> Result<Uuid, Response> {
        self.admit_row(art.path, art.size_bytes).await?;
        let id = proxy_helpers::insert_artifact_row_unless_taken(self.tx()?, &art)
            .await
            .map_err(|e| self.rules.failed_statement(e, db_error))?;
        // A writer that takes no publish lock got there first.
        id.ok_or_else(|| (self.rules.taken)())
    }

    /// Admit the row of `path` against the storage quotas and delete the row
    /// it replaces. For a handler whose insert is its own, on [`Self::tx`]
    /// right after this.
    pub(crate) async fn admit_row(&mut self, path: &str, size_bytes: i64) -> Result<(), Response> {
        let tx = self.tx.as_mut().ok_or_else(transaction_lost)?;
        self.writable.clear();
        // Admission first: it takes the quota locks, which must come before
        // the locks the triggers of a delete and an insert take.
        super::publish_quota::admit_publish_in_tx(tx, &self.db, self.repo.id, path, size_bytes)
            .await?;
        for (_, id) in self.superseded.iter().filter(|(at, _)| at == path) {
            delete_row(tx, *id, self.rules.live)
                .await
                .map_err(|e| self.rules.failed_statement(e, db_error))?;
        }
        Ok(())
    }

    /// Settle the publish: commit on `Ok`; on `Err`, or when the commit fails,
    /// roll back and remove the objects that no row names.
    pub(crate) async fn finish<T>(mut self, outcome: Result<T, Response>) -> Result<T, Response> {
        let failure = match outcome {
            Ok(value) => match self.commit().await {
                Ok(()) => {
                    self.objects.clear();
                    return Ok(value);
                }
                Err(failure) => failure,
            },
            Err(failure) => failure,
        };
        // Rolled back first: the cleanup takes the same locks on a connection
        // of its own, and would wait for this transaction for ever.
        if let Some(tx) = self.tx.take() {
            if let Err(e) = tx.rollback().await {
                warn!(error = %e, "could not roll back a failed publish");
            }
        }
        self.slot = None;
        if let Some(discard) = self.take_discard() {
            discard.await;
        }
        Err(failure)
    }

    async fn commit(&mut self) -> Result<(), Response> {
        let tx = self.tx.take().ok_or_else(transaction_lost)?;
        let committed = tx.commit().await;
        committed.map_err(|e| self.rules.failed_statement(e, db_error))
    }

    /// The cleanup of this publish's objects, or `None` when it has none.
    fn take_discard(&mut self) -> Option<impl Future<Output = ()> + Send + 'static> {
        let objects = std::mem::take(&mut self.objects);
        (!objects.is_empty()).then(|| {
            discard_objects(
                self.db.clone(),
                self.storage.clone(),
                self.repo.clone(),
                objects,
                self.lock_wait,
            )
        })
    }
}

impl Drop for LockedPublish<'_> {
    /// The request was dropped before `finish` settled the publish.
    fn drop(&mut self) {
        let (tx, storage_call) = (self.tx.take(), self.storage_call.take());
        let (slot, discard) = (self.slot.take(), self.take_discard());
        if tx.is_none() && storage_call.is_none() && discard.is_none() {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                // A storage call that is still running has the transaction.
                let tx = match storage_call {
                    Some(call) => call.await.ok().map(|(tx, _)| tx),
                    None => tx,
                };
                // Waits for a statement that is still running, a lock wait
                // above all: until it ends, the connection is in use.
                if let Some(tx) = tx {
                    let _ = tx.rollback().await;
                }
                drop(slot);
                if let Some(discard) = discard {
                    discard.await;
                }
            });
        }
    }
}

/// Run `work` to its end even when the request that waits for it is dropped, so
/// that a storage call never outlives the publish lock that covers it.
fn detached<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> JoinHandle<T> {
    tokio::spawn(tracing::Instrument::in_current_span(work))
}

/// The response for a failed statement of a publish. An RPM repository's layout
/// trigger refuses through the database, with an answer of its own.
fn db_error(e: sqlx::Error) -> Response {
    let text = e.to_string();
    match crate::services::rpm_layout::database_error(&text) {
        Some(refusal) => refusal.into_response(),
        None => super::db_err(text),
    }
}

/// Only reachable when the storage call that had the transaction panicked.
fn transaction_lost() -> Response {
    AppError::Internal("the publishing transaction is gone".to_string()).into_response()
}

/// Whether an `artifacts` row, live or trashed, names one of the objects at
/// `storage_keys`. A trashed row counts: its object is what a trash restore
/// serves, and the trash keeps it until the GC purges the row
/// (GHSA-2mmv-j8j3-cg5p).
///
/// On a repo-isolated backend the same key string in another repository is a
/// different object, so only this repository's rows count there. On a shared
/// namespace any row naming the key shares the object.
pub(crate) async fn object_referenced(
    conn: &mut PgConnection,
    repo: &PublishRepo,
    storage_keys: &[&str],
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM artifacts \
         WHERE storage_key = ANY($1) AND (repository_id = $2 OR NOT $3))",
    )
    .bind(storage_keys)
    .bind(repo.id)
    .bind(crate::storage::registry::backend_is_repo_isolated(
        &repo.location.backend,
    ))
    .fetch_one(conn)
    .await
}

/// Remove the object of a publish that never committed, unless a row names it
/// ([`discard_objects`]). For a publish that does not go through
/// [`LockedPublish`].
pub(crate) async fn discard_publish_object(
    db: &PgPool,
    storage: &Arc<dyn StorageBackend>,
    repo: PublishRepo,
    storage_key: &str,
) {
    let objects = vec![storage_key.to_string()];
    discard_objects(
        db.clone(),
        storage.clone(),
        repo,
        objects,
        PUBLISH_LOCK_WAIT,
    )
    .await;
}

/// Remove the objects of a publish that never committed, unless a row names
/// one of them: then they all stay, since a publish that did commit wrote them
/// together.
///
/// Decides under the locks of the keys, so it waits for a publish of one of
/// them that is still running and then sees its committed row or its rollback.
/// Past `lock_wait` it leaves the objects to that publish, which is writing
/// them. Best-effort: the caller is already returning the failure that
/// triggered this, so an error before a delete keeps the objects (fail closed)
/// and is only logged.
async fn discard_objects(
    db: PgPool,
    storage: Arc<dyn StorageBackend>,
    repo: PublishRepo,
    storage_keys: Vec<String>,
    lock_wait: Duration,
) {
    let logged = (repo.namespace, storage_keys.join(", "));
    let discard = async move {
        let storage_keys: std::collections::BTreeSet<&str> =
            storage_keys.iter().map(String::as_str).collect();
        let storage_keys: Vec<&str> = storage_keys.into_iter().collect();
        let mut tx = db.begin().await?;
        let keys = storage_keys.iter().copied();
        lock_publish(&mut tx, &repo, None, keys, lock_wait).await?;
        if object_referenced(&mut tx, &repo, &storage_keys).await? {
            return Ok(());
        }
        for storage_key in storage_keys {
            match storage.delete(storage_key).await {
                Ok(()) | Err(AppError::NotFound(_)) => {}
                Err(e) => warn!(
                    error = %e,
                    storage_key,
                    namespace = repo.namespace,
                    "failed to remove the object of an uncommitted publish; it stays \
                     unreferenced in storage and needs manual cleanup"
                ),
            }
        }
        tx.commit().await?;
        Ok::<(), AppError>(())
    };
    let undecided = match detached(discard).await {
        Ok(Ok(())) => return,
        Ok(Err(e)) => e.to_string(),
        Err(e) => e.to_string(),
    };
    let (namespace, storage_keys) = logged;
    warn!(
        error = %undecided,
        storage_keys,
        namespace,
        "could not decide whether the objects of an uncommitted publish are \
         unreferenced; they were kept"
    );
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    const PATH: &str = "pkg/1.0.0/pkg.bin";
    const OLD: &[u8] = b"the bytes published first";
    const NEW: &[u8] = b"other bytes for the same path";
    const BOUND: Duration = Duration::from_secs(30);
    /// The wait of a publish that is meant to give up.
    const SHORT_WAIT: Duration = Duration::from_millis(200);

    /// Where a publish of these tests is made to fail.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Fails {
        Never,
        AfterTheWrite,
        AfterTheInsert,
        /// The database refuses the commit.
        InTheCommit,
    }

    const INJECTED: StatusCode = StatusCode::IM_A_TEAPOT;

    fn rules(trashed: TrashedRow<'_>) -> PublishRules<'_> {
        PublishRules::new(trashed, || (StatusCode::CONFLICT, "taken").into_response())
    }

    /// The rules under which a row in either state gives way to any bytes: no
    /// Conan path is a release.
    fn replacing(trashed: bool) -> PublishRules<'static> {
        let rules = rules(TrashedRow::Released(&RepositoryFormat::Conan));
        if trashed {
            rules
        } else {
            rules.replacing_live()
        }
    }

    fn sha(bytes: &[u8]) -> String {
        proxy_helpers::sha256_hex(&Bytes::copy_from_slice(bytes))
    }

    async fn refusal(response: Response) -> (StatusCode, String) {
        use http_body_util::BodyExt;
        let status = response.status();
        let body = response.into_body().collect().await.expect("body");
        let body = String::from_utf8_lossy(&body.to_bytes()).into_owned();
        (status, body)
    }

    /// The repository's rows as `(id, trashed, sha256)`, and the object at the
    /// coordinate's key.
    type Outcome = (Vec<(Uuid, bool, String)>, Option<Bytes>);

    /// A hosted repository with its storage, and one coordinate to publish.
    struct Rig {
        pool: PgPool,
        state: SharedState,
        repo: PublishRepo,
        user_id: Uuid,
        dir: std::path::PathBuf,
        key: String,
    }

    impl Rig {
        async fn new(backend: &str, connections: u32) -> Option<Self> {
            let pool = crate::testing::try_pool_with(connections).await?;
            let (user_id, _) = tdh::create_user(&pool).await;
            let (id, state, dir, path) = if backend == "filesystem" {
                let (id, _, dir) = tdh::create_repo(&pool, "local", "hex").await;
                let path = dir.to_str().unwrap().to_string();
                (id, tdh::build_state(pool.clone(), &path), dir, path)
            } else {
                let (id, key, dir) = tdh::create_cloud_repo(&pool, "hex", user_id).await;
                let (state, _) = tdh::build_state_with_cloud(pool.clone(), backend);
                (id, state, dir, key)
            };
            let location = StorageLocation {
                backend: backend.to_string(),
                path,
            };
            Some(Self {
                pool,
                state,
                repo: PublishRepo {
                    id,
                    location,
                    namespace: SHARED_PUBLISH_LOCK_NAMESPACE,
                },
                user_id,
                dir,
                key: format!("hex/{id}/{PATH}"),
            })
        }

        fn storage(&self) -> Arc<dyn StorageBackend> {
            self.state
                .storage_for_repo(&self.repo.location)
                .expect("storage")
        }

        async fn stored(&self, key: &str) -> Option<Bytes> {
            self.storage().get(key).await.ok()
        }

        /// A row of `repository_id` at [`PATH`] that names `key`, and its object.
        async fn seed(&self, repository_id: Uuid, key: &str, bytes: &[u8], trashed: bool) -> Uuid {
            self.storage()
                .put(key, Bytes::copy_from_slice(bytes))
                .await
                .expect("seed object");
            sqlx::query_scalar(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, is_deleted) \
                 VALUES ($1, $2, 'pkg', '1.0.0', $3, $4, 'application/octet-stream', $5, $6) \
                 RETURNING id",
            )
            .bind(repository_id)
            .bind(PATH)
            .bind(bytes.len() as i64)
            .bind(sha(bytes))
            .bind(key)
            .bind(trashed)
            .fetch_one(&self.pool)
            .await
            .expect("seed row")
        }

        fn artifact<'b>(
            &self,
            path: &'b str,
            storage_key: &'b str,
            (bytes, checksum_sha256): (&[u8], &'b str),
        ) -> NewArtifact<'b> {
            NewArtifact {
                repository_id: self.repo.id,
                path,
                name: "pkg",
                version: "1.0.0",
                size_bytes: bytes.len() as i64,
                checksum_sha256,
                content_type: "application/octet-stream",
                storage_key,
                uploaded_by: self.user_id,
            }
        }

        async fn begin<'r>(
            &self,
            rules: PublishRules<'r>,
            targets: &[PublishTarget<'_>],
        ) -> Result<LockedPublish<'r>, Response> {
            LockedPublish::begin(&self.state, self.repo.clone(), rules, targets).await
        }

        /// Publish `bytes` at the coordinate, as a handler does.
        async fn publish(
            &self,
            rules: PublishRules<'_>,
            bytes: &'static [u8],
            fails: Fails,
        ) -> Result<Uuid, (StatusCode, String)> {
            let checksum = sha(bytes);
            let art = self.artifact(PATH, &self.key, (bytes, &checksum));
            let fault = match fails {
                Fails::InTheCommit => {
                    let deferred = "DEFERRABLE INITIALLY DEFERRED";
                    let raise = "RAISE EXCEPTION 'injected commit fault';";
                    let when = ("CONSTRAINT TRIGGER", "INSERT", deferred, "NEW");
                    Some(self.on_row(when, raise).await)
                }
                _ => None,
            };
            let published = async {
                let mut publish = self.begin(rules, &[(&art).into()]).await?;
                let outcome = async {
                    publish
                        .put_bytes(&self.key, Bytes::from_static(bytes))
                        .await?;
                    assert_eq!(self.stored(&self.key).await.as_deref(), Some(bytes));
                    if fails == Fails::AfterTheWrite {
                        return Err(INJECTED.into_response());
                    }
                    let id = publish.insert_published(art).await?;
                    if fails == Fails::AfterTheInsert {
                        return Err(INJECTED.into_response());
                    }
                    Ok(id)
                }
                .await;
                publish.finish(outcome).await
            }
            .await;
            if let Some(fault) = fault {
                self.drop_trigger(&fault).await;
            }
            match published {
                Ok(id) => Ok(id),
                Err(response) => Err(refusal(response).await),
            }
        }

        /// Run the publishes of this rig on sessions whose `setting` is
        /// `limit`; the rig's own statements keep the server's. `false` on a
        /// server that does not know the setting.
        async fn limit_sessions(&mut self, setting: &str, limit: Duration) -> bool {
            let known: Option<String> = sqlx::query_scalar("SELECT current_setting($1, true)")
                .bind(setting)
                .fetch_one(&self.pool)
                .await
                .expect("look for the setting");
            if known.is_none() {
                return false;
            }
            let url = crate::testing::require_db_url().expect("the rig has a database");
            let options: sqlx::postgres::PgConnectOptions = url.parse().expect("DATABASE_URL");
            let limited = sqlx::postgres::PgPoolOptions::new()
                .max_connections(4)
                .connect_with(options.options([(setting, limit.as_millis().to_string())]))
                .await
                .expect("a pool of limited sessions");
            self.state = tdh::build_state(limited, self.dir.to_str().unwrap());
            true
        }

        /// Publish `bytes` at the coordinate into `storage`.
        async fn publish_into(
            &self,
            storage: Arc<dyn StorageBackend>,
            bytes: &'static [u8],
        ) -> Result<Uuid, (StatusCode, String)> {
            let checksum = sha(bytes);
            let art = self.artifact(PATH, &self.key, (bytes, &checksum));
            let published = async {
                let rules = rules(TrashedRow::SameBytes);
                let mut publish = self.begin(rules, &[(&art).into()]).await?;
                publish.storage = storage;
                let outcome = async {
                    let body = Bytes::from_static(bytes);
                    publish.put_bytes(&self.key, body).await?;
                    publish.insert_published(art).await
                }
                .await;
                publish.finish(outcome).await
            }
            .await;
            match published {
                Ok(id) => Ok(id),
                Err(response) => Err(refusal(response).await),
            }
        }

        /// Let storage GC collect the repository's trash.
        async fn collect_trash(&self) {
            let registry = self.state.storage_registry.clone();
            crate::services::storage_gc_service::StorageGcService::new(self.pool.clone(), registry)
                .run_gc_for_repository(self.repo.id, false)
                .await
                .expect("storage gc");
            let rows: i64 =
                sqlx::query_scalar("SELECT count(*) FROM artifacts WHERE repository_id = $1")
                    .bind(self.repo.id)
                    .fetch_one(&self.pool)
                    .await
                    .expect("count rows");
            assert_eq!(rows, 0, "storage GC left a row");
        }

        /// A publish of `key` in a task of its own, once it is in its storage
        /// call.
        async fn storing(&self, key: &str) -> (Arc<SlowStorage>, JoinHandle<Result<(), Response>>) {
            let checksum = sha(NEW);
            let art = self.artifact(key, key, (NEW, &checksum));
            let begun = self.begin(replacing(true), &[(&art).into()]).await;
            let mut publish = begun.expect("claimed");
            let slow = Arc::new(SlowStorage::default());
            publish.storage = slow.clone();
            let key = key.to_string();
            let request = tokio::spawn(async move {
                let written = publish.put_bytes(&key, Bytes::from_static(NEW)).await;
                publish.finish(written).await
            });
            slow.started.notified().await;
            (slow, request)
        }

        fn free_slots(&self) -> usize {
            self.state.publish_slots.available_permits()
        }

        /// Run `body` after each `event` on a row of the repository.
        async fn on_row(
            &self,
            (kind, event, options, row): (&str, &str, &str, &str),
            body: &str,
        ) -> String {
            let repository_id = self.repo.id;
            let name = format!("ak_test_publish_{}", repository_id.simple());
            let statements = [
                format!(
                    "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS \
                     $f$ BEGIN {body} RETURN NULL; END $f$"
                ),
                format!(
                    "CREATE {kind} {name} AFTER {event} ON artifacts {options} FOR EACH ROW \
                     WHEN ({row}.repository_id = '{repository_id}') EXECUTE FUNCTION {name}()"
                ),
            ];
            tdh::run_test_ddl(&self.pool, &statements).await;
            name
        }

        async fn drop_trigger(&self, name: &str) {
            tdh::drop_test_trigger(&self.pool, "artifacts", name, name).await;
        }

        async fn lock(&self, conn: &mut PgConnection) -> Result<(), sqlx::Error> {
            let backend = &self.repo.location.backend;
            lock_publish_key(conn, self.repo.namespace, self.repo.id, backend, &self.key).await
        }

        /// A transaction that holds the lock of the coordinate's key.
        async fn locked(&self) -> Transaction<'static, Postgres> {
            let mut holder = self.pool.begin().await.expect("begin");
            self.lock(&mut holder).await.expect("lock");
            holder
        }

        /// Publish `bytes` while `holder` is open, and once the publish waits
        /// for it, run `meanwhile` and commit `holder`.
        async fn publish_behind(
            &self,
            mut holder: Transaction<'static, Postgres>,
            rules: PublishRules<'_>,
            bytes: &'static [u8],
            meanwhile: impl Future<Output = ()>,
        ) -> Result<Uuid, (StatusCode, String)> {
            let (published, ()) =
                tokio::join!(self.publish(rules, bytes, Fails::Never), async move {
                    self.until_blocked_by(&mut holder).await;
                    meanwhile.await;
                    holder.commit().await.expect("commit the holder");
                });
            published
        }

        async fn until_blocked_by(&self, holder: &mut PgConnection) {
            let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(holder)
                .await
                .expect("backend pid");
            let blocked = async {
                while !sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                     WHERE wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid)))",
                )
                .bind(pid)
                .fetch_one(&self.pool)
                .await
                .expect("look for a waiting session")
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(BOUND, blocked)
                .await
                .expect("no session waits for the holder");
        }

        /// Remove the repository, and tell what was in it.
        async fn stop(self) -> Outcome {
            let rows = sqlx::query_as(
                "SELECT id, is_deleted, checksum_sha256::text FROM artifacts \
                 WHERE repository_id = $1 ORDER BY path",
            )
            .bind(self.repo.id)
            .fetch_all(&self.pool)
            .await
            .expect("read rows");
            let stored = self.stored(&self.key).await;
            tdh::cleanup(&self.pool, self.repo.id, self.user_id).await;
            let _ = std::fs::remove_dir_all(&self.dir);
            (rows, stored)
        }
    }

    /// A failure [`Rig::publish`] was made to have, and no other.
    fn assert_injected(published: &Result<Uuid, (StatusCode, String)>, fails: Fails) {
        let status = match fails {
            Fails::InTheCommit => StatusCode::INTERNAL_SERVER_ERROR,
            _ => INJECTED,
        };
        let answered = published.as_ref().map_err(|(status, _)| *status);
        assert_eq!(answered, Err(status), "{fails:?}: {published:?}");
    }

    #[tokio::test]
    async fn a_failed_publish_leaves_no_row_and_no_object_6972() {
        for fails in [
            Fails::AfterTheWrite,
            Fails::AfterTheInsert,
            Fails::InTheCommit,
        ] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            let published = rig.publish(replacing(true), NEW, fails).await;
            let left = rig.stop().await;
            assert_injected(&published, fails);
            assert_eq!(left, (vec![], None), "{fails:?}");
        }
    }

    #[tokio::test]
    async fn a_publish_replaces_the_row_that_gives_way_6972() {
        for (trashed, bytes) in [(true, OLD), (true, NEW), (false, OLD), (false, NEW)] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            rig.seed(rig.repo.id, &rig.key, OLD, trashed).await;
            let published = rig.publish(replacing(trashed), bytes, Fails::Never).await;
            let left = rig.stop().await;
            let id = published.expect("published");
            let want = (
                vec![(id, false, sha(bytes))],
                Some(Bytes::from_static(bytes)),
            );
            assert_eq!(left, want, "trashed: {trashed}");
        }
    }

    /// The write left the row's object as it was, so the rollback must bring
    /// the row back and the cleanup must keep the object.
    #[tokio::test]
    async fn a_failed_publish_keeps_a_row_of_the_same_bytes_6972() {
        for (trashed, fails) in [
            (true, Fails::AfterTheWrite),
            (true, Fails::AfterTheInsert),
            (true, Fails::InTheCommit),
            (false, Fails::AfterTheInsert),
        ] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            let id = rig.seed(rig.repo.id, &rig.key, OLD, trashed).await;
            let published = rig.publish(replacing(trashed), OLD, fails).await;
            let left = rig.stop().await;
            assert_injected(&published, fails);
            let want = (vec![(id, trashed, sha(OLD))], Some(Bytes::from_static(OLD)));
            assert_eq!(left, want, "trashed: {trashed}, {fails:?}");
        }
    }

    /// The row's bytes are overwritten, so it must not come back.
    #[tokio::test]
    async fn a_failed_publish_brings_no_row_back_without_its_bytes_6972() {
        for (trashed, fails) in [
            (true, Fails::AfterTheWrite),
            (true, Fails::AfterTheInsert),
            (true, Fails::InTheCommit),
            (false, Fails::AfterTheInsert),
        ] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            rig.seed(rig.repo.id, &rig.key, OLD, trashed).await;
            let published = rig.publish(replacing(trashed), NEW, fails).await;
            let left = rig.stop().await;
            assert_injected(&published, fails);
            assert_eq!(left, (vec![], None), "trashed: {trashed}, {fails:?}");
        }
    }

    #[tokio::test]
    async fn a_restore_during_the_lock_wait_is_a_conflict_6972() {
        let Some(rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let id = rig.seed(rig.repo.id, &rig.key, OLD, true).await;
        let restore = async {
            sqlx::query("UPDATE artifacts SET is_deleted = false WHERE id = $1")
                .bind(id)
                .execute(&rig.pool)
                .await
                .expect("restore");
        };
        let holder = rig.locked().await;
        let published = rig
            .publish_behind(holder, replacing(true), NEW, restore)
            .await;
        let left = rig.stop().await;
        assert_eq!(published, Err((StatusCode::CONFLICT, "taken".to_string())));
        let want = (vec![(id, false, sha(OLD))], Some(Bytes::from_static(OLD)));
        assert_eq!(left, want);
    }

    /// The publish has seen the trashed row when a restore of it commits.
    #[tokio::test]
    async fn a_restore_after_the_claim_is_a_conflict_6972() {
        for bytes in [OLD, NEW] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            let id = rig.seed(rig.repo.id, &rig.key, OLD, true).await;
            let mut restore = rig.pool.begin().await.expect("begin");
            sqlx::query("UPDATE artifacts SET is_deleted = false WHERE id = $1")
                .bind(id)
                .execute(&mut *restore)
                .await
                .expect("restore");
            // Its delete of the row waits for the restore.
            let published = rig
                .publish_behind(restore, replacing(true), bytes, async {})
                .await;
            let left = rig.stop().await;
            assert_eq!(published, Err((StatusCode::CONFLICT, "taken".to_string())));
            let want = (vec![(id, false, sha(OLD))], Some(Bytes::from_static(OLD)));
            assert_eq!(left, want);
        }
    }

    #[tokio::test]
    async fn a_protected_trashed_row_takes_its_own_bytes_only_6972() {
        for protected in [
            TrashedRow::SameBytes,
            TrashedRow::Released(&RepositoryFormat::Hex),
        ] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            let id = rig.seed(rig.repo.id, &rig.key, OLD, true).await;
            let refused = rig.publish(rules(protected), NEW, Fails::Never).await;
            let untouched = rig.stored(&rig.key).await;
            let trashed: bool =
                sqlx::query_scalar("SELECT is_deleted FROM artifacts WHERE id = $1")
                    .bind(id)
                    .fetch_one(&rig.pool)
                    .await
                    .expect("the trashed row is still there");
            let accepted = rig.publish(rules(protected), OLD, Fails::Never).await;
            rig.stop().await;
            let (status, body) = refused.expect_err("other bytes are refused");
            assert_eq!(status, StatusCode::CONFLICT);
            assert!(body.contains("already exists and is immutable"), "{body}");
            assert_eq!(untouched, Some(Bytes::from_static(OLD)));
            assert!(trashed);
            assert!(accepted.is_ok(), "{accepted:?}");
        }
    }

    /// Storage GC removes a deleted release with its file. The release stays
    /// reserved for its own bytes.
    #[tokio::test]
    async fn a_collected_release_takes_its_own_bytes_only_6972() {
        for protected in [
            TrashedRow::SameBytes,
            TrashedRow::Released(&RepositoryFormat::Hex),
        ] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            rig.seed(rig.repo.id, &rig.key, OLD, true).await;
            rig.collect_trash().await;
            let refused = rig.publish(rules(protected), NEW, Fails::Never).await;
            let written = rig.stored(&rig.key).await;
            let accepted = rig.publish(rules(protected), OLD, Fails::Never).await;
            let left = rig.stop().await;
            let (status, body) = refused.expect_err("other bytes are refused");
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            let reserved = release_ledger::reserved_release_message(PATH);
            assert!(body.contains(&reserved), "{body}");
            assert_eq!(written, None, "the refused publish wrote its file");
            let id = accepted.expect("its own bytes come back");
            let want = (vec![(id, false, sha(OLD))], Some(Bytes::from_static(OLD)));
            assert_eq!(left, want);
        }
    }

    #[tokio::test]
    async fn a_key_another_repository_claims_during_the_wait_is_refused_6972() {
        let Some(rig) = Rig::new("s3", 4).await else {
            return;
        };
        let (other, _, dir) = tdh::create_cloud_repo(&rig.pool, "hex", rig.user_id).await;
        let claim = async {
            rig.seed(other, &rig.key, OLD, false).await;
        };
        let holder = rig.locked().await;
        let published = rig
            .publish_behind(holder, replacing(true), NEW, claim)
            .await;
        let pool = rig.pool.clone();
        let left = rig.stop().await;
        tdh::cleanup_member_repo(&pool, other, &dir).await;
        let (status, body) = published.expect_err("the key belongs to another repository");
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(body.contains("another repository"), "{body}");
        assert_eq!(left, (vec![], Some(Bytes::from_static(OLD))));
    }

    #[tokio::test]
    async fn objects_written_together_stay_or_go_together_6972() {
        let Some(rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let sidecar = format!("{}.sig", rig.key);
        let (old, new) = (sha(OLD), sha(NEW));
        let art = rig.artifact(PATH, &rig.key, (OLD, &old));
        let targets = [
            PublishTarget {
                path: None,
                storage_key: &sidecar,
                checksum_sha256: &new,
                size_bytes: NEW.len() as i64,
            },
            (&art).into(),
        ];
        let fail = || async {
            let mut publish = rig.begin(replacing(true), &targets).await.expect("claimed");
            for (key, bytes) in [(&rig.key, OLD), (&sidecar, NEW)] {
                publish
                    .put_bytes(key, Bytes::from_static(bytes))
                    .await
                    .expect("written");
            }
            let failed: Result<(), Response> = publish.finish(Err(INJECTED.into_response())).await;
            assert!(failed.is_err());
            (rig.stored(&rig.key).await, rig.stored(&sidecar).await)
        };
        let id = rig.seed(rig.repo.id, &rig.key, OLD, true).await;
        let one_is_named = fail().await;
        sqlx::query("DELETE FROM artifacts WHERE id = $1")
            .bind(id)
            .execute(&rig.pool)
            .await
            .expect("purge the row");
        let none_is_named = fail().await;
        rig.stop().await;
        let both = (Some(Bytes::from_static(OLD)), Some(Bytes::from_static(NEW)));
        assert_eq!(one_is_named, both);
        assert_eq!(none_is_named, (None, None));
    }

    #[derive(Default)]
    enum PutEnds {
        #[default]
        Well,
        InAnError,
        InAPanic,
    }

    /// Storage whose `put` lands when the test says so, and ends as it says.
    #[derive(Default)]
    struct SlowStorage {
        ends: PutEnds,
        inner: Arc<tdh::MemStorage>,
        started: Notify,
        go_on: Notify,
        landed: AtomicBool,
        deleted: Notify,
    }

    #[async_trait::async_trait]
    impl StorageBackend for SlowStorage {
        async fn put(&self, key: &str, content: Bytes) -> crate::error::Result<()> {
            self.started.notify_one();
            self.go_on.notified().await;
            self.landed.store(true, Ordering::SeqCst);
            self.inner.put(key, content).await?;
            match self.ends {
                PutEnds::Well => Ok(()),
                PutEnds::InAnError => Err(AppError::Storage("injected".to_string())),
                PutEnds::InAPanic => panic!("injected storage panic"),
            }
        }
        async fn get(&self, key: &str) -> crate::error::Result<Bytes> {
            self.inner.get(key).await
        }
        async fn exists(&self, key: &str) -> crate::error::Result<bool> {
            self.inner.exists(key).await
        }
        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
        async fn delete(&self, key: &str) -> crate::error::Result<()> {
            self.inner.delete(key).await?;
            self.deleted.notify_one();
            Ok(())
        }
    }

    /// The bytes may have landed although the call failed.
    #[tokio::test]
    async fn a_failed_write_leaves_no_object_6972() {
        for ends in [PutEnds::InAnError, PutEnds::InAPanic] {
            let Some(rig) = Rig::new("filesystem", 1).await else {
                return;
            };
            let storage = Arc::new(SlowStorage {
                ends,
                ..Default::default()
            });
            storage.go_on.notify_one();
            let checksum = sha(NEW);
            let art = rig.artifact(PATH, &rig.key, (NEW, &checksum));
            let mut publish = rig
                .begin(replacing(true), &[(&art).into()])
                .await
                .expect("claimed");
            publish.storage = storage.clone();
            let written = publish.put_bytes(&rig.key, Bytes::from_static(NEW)).await;
            let finished = tokio::time::timeout(BOUND, publish.finish(written)).await;
            let left = storage.inner.objects.lock().unwrap().len();
            rig.stop().await;
            let failure = finished.expect("the cleanup waits for the publish");
            let status = failure.expect_err("the write failed").status();
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert!(storage.landed.load(Ordering::SeqCst));
            assert_eq!(left, 0, "the object of a failed write stayed");
        }
    }

    /// The name is the client's, so this is no server error (#1047).
    #[tokio::test]
    async fn a_name_the_file_system_cannot_hold_is_a_bad_request_6972() {
        let Some(rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let key = format!("hex/{}/{}/pkg.bin", rig.repo.id, "n".repeat(300));
        let checksum = sha(NEW);
        let art = rig.artifact(PATH, &key, (NEW, &checksum));
        let mut publish = rig
            .begin(replacing(true), &[(&art).into()])
            .await
            .expect("claimed");
        let written = publish.put_bytes(&key, Bytes::from_static(NEW)).await;
        let refused = match publish.finish(written).await {
            Ok(()) => panic!("stored a name of 300 characters"),
            Err(response) => refusal(response).await,
        };
        let left = rig.stop().await;
        let (status, body) = refused;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("PATH_TOO_LONG"), "{body}");
        assert_eq!(left, (vec![], None));
    }

    /// Unless the format sets an answer of its own, a refused write is
    /// answered as the shared helper for its kind of body always did.
    #[tokio::test]
    async fn a_refused_write_is_answered_by_the_kind_of_its_body_6972() {
        let Some(rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let checksum = sha(NEW);
        let art = rig.artifact(PATH, &rig.key, (NEW, &checksum));
        let bytes = || StagedWrite::Bytes(Bytes::from_static(NEW));
        let staged = || StagedWrite::Copy("staged".to_string());
        let own = || replacing(true).storage_errors(|_| INJECTED.into_response());
        let full = tdh::minio_quota_exceeded_error();
        let other = "S3 request failed: access denied".to_string();
        let mut answers = Vec::new();
        for (rules, body, message) in [
            (replacing(true), bytes(), &full),
            (replacing(true), staged(), &full),
            (replacing(true), bytes(), &other),
            (replacing(true), staged(), &other),
            (own(), bytes(), &full),
            (own(), staged(), &other),
        ] {
            let begun = rig.begin(rules, &[(&art).into()]).await;
            let mut publish = begun.expect("claimed");
            publish.storage = Arc::new(tdh::FailingStorage::new(message));
            let written = publish.put(&rig.key, body).await;
            let refused = publish.finish(written).await.expect_err("refused");
            let (status, body) = refusal(refused).await;
            answers.push((status, tdh::error_code_or_text(body.as_bytes())));
        }
        rig.stop().await;
        let want = [
            (StatusCode::INSUFFICIENT_STORAGE, "insufficient_storage"),
            (StatusCode::INSUFFICIENT_STORAGE, "insufficient_storage"),
            (StatusCode::INTERNAL_SERVER_ERROR, "STORAGE_ERROR"),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Storage operation failed",
            ),
            (INJECTED, ""),
            (INJECTED, ""),
        ];
        assert_eq!(
            answers,
            want.map(|(status, said)| (status, said.to_string()))
        );
    }

    #[tokio::test]
    async fn a_failed_statement_is_answered_in_the_formats_envelope_6972() {
        for (rules, want) in [
            (
                replacing(true),
                (StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
            ),
            (
                replacing(true).db_errors(|_| INJECTED.into_response()),
                (INJECTED, ""),
            ),
        ] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            let published = rig.publish(rules, NEW, Fails::InTheCommit).await;
            rig.stop().await;
            let (status, body) = published.expect_err("the commit failed");
            let said = tdh::error_code_or_text(body.as_bytes());
            assert_eq!((status, said.as_str()), want);
        }
    }

    /// A client that disconnects drops the request while the storage call
    /// still runs. The lock must stay until the bytes have landed, and the
    /// bytes must go.
    #[tokio::test]
    async fn a_dropped_request_keeps_its_lock_until_the_write_ends_6972() {
        // One connection for the publish, one for the probe below: a cleanup
        // that checked out its own while the write runs would take the second.
        let Some(rig) = Rig::new("filesystem", 2).await else {
            return;
        };
        let (slow, request) = rig.storing(&rig.key).await;
        request.abort();
        let dropped = request.await.is_err();

        let mut probe = rig.pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL lock_timeout = '300ms'")
            .execute(&mut *probe)
            .await
            .expect("set lock timeout");
        let locked_out = rig.lock(&mut probe).await.is_err();
        drop(probe);
        let landed_early = slow.landed.load(Ordering::SeqCst);
        let slots_during = rig.free_slots();
        slow.go_on.notify_one();
        let removed = tokio::time::timeout(BOUND, slow.deleted.notified()).await;
        let slots_after = rig.free_slots();
        let left = slow.inner.objects.lock().unwrap().len();
        rig.stop().await;
        assert!(dropped, "the request was dropped during its write");
        assert!(!landed_early);
        assert!(locked_out, "the lock went before the write had ended");
        assert!(removed.is_ok(), "the object of a dropped publish stayed");
        assert_eq!(left, 0);
        assert_eq!((slots_during, slots_after), (0, 1));
    }

    /// A connection waits for the lock until its query ends, also when the
    /// request is gone. Its slot must stay with it: retries of one slow upload
    /// would take every connection of the pool.
    #[tokio::test]
    async fn a_request_dropped_in_its_lock_wait_keeps_its_slot_6972() {
        let Some(rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let mut holder = rig.locked().await;
        let checksum = sha(NEW);
        let art = rig.artifact(PATH, &rig.key, (NEW, &checksum));
        let targets = [(&art).into()];
        tokio::select! {
            _ = rig.begin(replacing(true), &targets) => panic!("claimed a locked key"),
            () = rig.until_blocked_by(&mut holder) => {}
        }
        let slots_during = rig.free_slots();
        holder.rollback().await.expect("release the key");
        let given_back = tokio::time::timeout(BOUND, async {
            while rig.free_slots() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let given_back = given_back.await.is_ok();
        rig.stop().await;
        assert_eq!(slots_during, 1);
        assert!(given_back, "the slot of a dropped request never came back");
    }

    #[tokio::test]
    async fn a_request_dropped_after_its_insert_leaves_nothing_6972() {
        let Some(rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let checksum = sha(NEW);
        let art = rig.artifact(PATH, &rig.key, (NEW, &checksum));
        let mut publish = rig
            .begin(replacing(true), &[(&art).into()])
            .await
            .expect("claimed");
        publish
            .put_bytes(&rig.key, Bytes::from_static(NEW))
            .await
            .expect("written");
        publish.insert_published(art).await.expect("inserted");
        drop(publish);
        let gone = tokio::time::timeout(BOUND, async {
            while rig.stored(&rig.key).await.is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let gone = gone.await.is_ok();
        let (rows, _) = rig.stop().await;
        assert!(gone, "the object of a dropped publish stayed");
        assert_eq!(rows, vec![]);
    }

    /// N publishes that each wait for a second connection would exhaust the
    /// pool, so a pool of one must do for a publish and for its cleanup.
    #[tokio::test]
    async fn a_publish_needs_one_connection_6972() {
        let Some(rig) = Rig::new("filesystem", 1).await else {
            return;
        };
        rig.seed(rig.repo.id, &rig.key, OLD, true).await;
        let both = async {
            (
                rig.publish(replacing(true), NEW, Fails::AfterTheInsert)
                    .await,
                rig.publish(replacing(true), NEW, Fails::Never).await,
            )
        };
        let published = tokio::time::timeout(BOUND, both).await;
        rig.stop().await;
        let (failed, published) = published.expect("a publish waited for a second connection");
        assert_eq!(failed, Err((INJECTED, String::new())));
        assert!(published.is_ok(), "{published:?}");
    }

    /// A publish keeps its connection while its file is stored, so a few large
    /// uploads could take the whole pool. The third one here waits without a
    /// connection, and goes on when one of the others ends.
    #[tokio::test]
    async fn publishes_take_at_most_half_of_the_pool_6972() {
        let Some(rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let keys = ["a", "b", "c"].map(|name| format!("{}.{name}", rig.key));
        let (first, first_request) = rig.storing(&keys[0]).await;
        let (second, second_request) = rig.storing(&keys[1]).await;
        let checksum = sha(NEW);
        let art = rig.artifact(&keys[2], &keys[2], (NEW, &checksum));
        let targets = [(&art).into()];
        let mut third = Box::pin(rig.begin(replacing(true), &targets));
        let waits = tokio::time::timeout(Duration::from_millis(300), &mut third)
            .await
            .is_err();
        let others = async { tokio::join!(rig.pool.acquire(), rig.pool.acquire()) };
        let others = tokio::time::timeout(BOUND, others).await;
        let half_is_free = matches!(others, Ok((Ok(_), Ok(_))));
        drop(others);
        first.go_on.notify_one();
        let went_on = match tokio::time::timeout(BOUND, third).await {
            Ok(Ok(publish)) => publish.finish(Ok(())).await.is_ok(),
            _ => false,
        };
        second.go_on.notify_one();
        for request in [first_request, second_request] {
            let stored = request.await.expect("the request ran to its end");
            assert!(stored.is_ok(), "{stored:?}");
        }
        rig.stop().await;
        assert!(waits, "a third publish took more than half of the pool");
        assert!(half_is_free, "the waiting publish holds a connection");
        assert!(
            went_on,
            "the third publish did not get the slot of the first"
        );
    }

    /// A publish sends PostgreSQL nothing while its file is stored. A server
    /// whose `setting` ends the session for that lets go of the lock, and a
    /// second publish commits its row before the first one's bytes land.
    async fn assert_a_publish_outlives(setting: &str) {
        const LIMIT: Duration = Duration::from_millis(500);
        let Some(mut rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        if !rig.limit_sessions(setting, LIMIT).await {
            rig.stop().await;
            return;
        }
        let slow = Arc::new(SlowStorage::default());
        let second = async {
            slow.started.notified().await;
            tokio::time::sleep(2 * LIMIT).await;
            // The write ends once a second publish that finds the lock free has
            // had the time to commit.
            let first_goes_on = async {
                tokio::time::sleep(LIMIT).await;
                slow.go_on.notify_one();
            };
            tokio::join!(rig.publish_into(slow.inner.clone(), NEW), first_goes_on).0
        };
        let (first, second) = tokio::join!(rig.publish_into(slow.clone(), OLD), second);
        let stored = slow.inner.get(&rig.key).await.ok();
        let (rows, _) = rig.stop().await;
        let whose = |found: String| if found == sha(OLD) { "first" } else { "second" };
        let named: Vec<_> = rows.into_iter().map(|(_, _, sha)| whose(sha)).collect();
        let stored: Vec<_> = stored.iter().map(|bytes| whose(sha(bytes))).collect();
        let ended = format!("With {setting} the publishes ended in {first:?} and {second:?}");
        assert_eq!(
            (named, stored),
            (vec!["first"], vec!["first"]),
            "whose bytes the row names, and whose are stored. {ended}"
        );
        assert!(first.is_ok(), "{first:?}");
        assert_eq!(second, Err((StatusCode::CONFLICT, "taken".to_string())));
    }

    #[tokio::test]
    async fn an_idle_session_limit_does_not_end_a_publish_during_its_write_6972() {
        assert_a_publish_outlives("idle_in_transaction_session_timeout").await;
    }

    /// PostgreSQL has this limit since version 17: nothing to test on a server
    /// without it.
    #[tokio::test]
    async fn a_transaction_limit_does_not_end_a_publish_during_its_write_6972() {
        assert_a_publish_outlives("transaction_timeout").await;
    }

    /// A `statement_timeout` shorter than the wait ends it as well.
    #[tokio::test]
    async fn a_statement_timeout_during_the_wait_asks_for_a_retry_6972() {
        let Some(mut rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let limited = rig.limit_sessions("statement_timeout", Duration::from_secs(1));
        assert!(limited.await);
        let holder = rig.locked().await;
        let refused = rig.publish(replacing(true), NEW, Fails::Never).await;
        holder.rollback().await.expect("release the key");
        let left = rig.stop().await;
        let (status, body) = refused.expect_err("claimed a locked key");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains(PUBLISH_BUSY_MESSAGE), "{body}");
        assert_eq!(left, (vec![], None));
    }

    /// Uploads that all wait for a slot would pile up without an answer.
    #[tokio::test]
    async fn the_wait_for_a_slot_is_bounded_6972() {
        let Some(rig) = Rig::new("filesystem", 2).await else {
            return;
        };
        let slots = rig.free_slots() as u32;
        let busy = rig.state.publish_slots.clone().acquire_many_owned(slots);
        let busy = busy.await.expect("every slot");
        let checksum = sha(NEW);
        let art = rig.artifact(PATH, &rig.key, (NEW, &checksum));
        let targets = [(&art).into()];
        let (repo, rules) = (rig.repo.clone(), replacing(true));
        let begun = LockedPublish::begin_waiting(&rig.state, repo, rules, &targets, SHORT_WAIT);
        let begun = tokio::time::timeout(Duration::from_secs(5), begun).await;
        drop(busy);
        let accepted = rig.publish(replacing(true), NEW, Fails::Never).await;
        rig.stop().await;
        let refused = match begun {
            Ok(Ok(_)) => panic!("began without a slot"),
            Ok(Err(response)) => refusal(response).await,
            Err(_) => panic!("still waits for a slot after 25 times its wait"),
        };
        let (status, body) = refused;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains(PUBLISH_SLOTS_BUSY_MESSAGE), "{body}");
        assert!(accepted.is_ok(), "the slot is lost: {accepted:?}");
    }

    /// Who holds the lock is writing the object: a publish that has waited long
    /// enough asks the client to retry, and a cleanup leaves it the object.
    #[tokio::test]
    async fn the_wait_for_a_busy_key_is_bounded_6972() {
        let Some(rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let checksum = sha(NEW);
        let art = rig.artifact(PATH, &rig.key, (NEW, &checksum));
        let targets = [(&art).into()];
        let begin = || {
            let repo = rig.repo.clone();
            LockedPublish::begin_waiting(&rig.state, repo, replacing(true), &targets, SHORT_WAIT)
        };
        let discard = || {
            let objects = vec![rig.key.clone()];
            let (db, storage) = (rig.pool.clone(), rig.storage());
            discard_objects(db, storage, rig.repo.clone(), objects, SHORT_WAIT)
        };
        let old = Bytes::from_static(OLD);
        rig.storage().put(&rig.key, old.clone()).await.expect("put");
        let holder = rig.locked().await;
        let refused = match begin().await {
            Ok(_) => panic!("claimed a locked key"),
            Err(response) => refusal(response).await,
        };
        discard().await;
        let kept = rig.stored(&rig.key).await;
        holder.rollback().await.expect("release the key");

        let mut publish = begin().await.expect("claimed");
        let setting = "SELECT current_setting('lock_timeout')";
        let later: String = sqlx::query_scalar(setting)
            .fetch_one(&mut **publish.tx().expect("open"))
            .await
            .expect("read the setting");
        let usual: String = sqlx::query_scalar(setting)
            .fetch_one(&rig.pool)
            .await
            .expect("read the setting");
        let _: Result<(), Response> = publish.finish(Err(INJECTED.into_response())).await;
        discard().await;
        let left = rig.stop().await;
        let (status, body) = refused;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains(PUBLISH_BUSY_MESSAGE), "{body}");
        assert_eq!(kept, Some(old));
        assert_eq!(later, usual, "later statements wait as they always did");
        assert_eq!(left, (vec![], None));
    }

    /// The tests here keep a publish open and run more statements meanwhile.
    /// Another test that drops its trigger from `artifacts` waits for the
    /// publish to end, and must not hold up the statements that come first.
    #[tokio::test]
    async fn a_waiting_trigger_drop_lets_other_statements_pass_6972() {
        let Some(rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let checksum = sha(NEW);
        let art = rig.artifact(PATH, &rig.key, (NEW, &checksum));
        let begun = rig.begin(replacing(true), &[(&art).into()]).await;
        let mut publish = begun.expect("claimed");
        let (pool, none) = (rig.pool.clone(), "ak_test_no_such_trigger");
        let dropping = tokio::spawn(async move {
            tdh::drop_test_trigger(&pool, "artifacts", none, none).await;
        });
        rig.until_blocked_by(publish.tx().expect("open")).await;
        let seeded = rig.seed(rig.repo.id, "hex/elsewhere", OLD, false);
        let passed = tokio::time::timeout(BOUND, seeded).await.is_ok();
        let waits = !dropping.is_finished();
        let _: Result<(), Response> = publish.finish(Err(INJECTED.into_response())).await;
        dropping.await.expect("dropped once the publish had ended");
        rig.stop().await;
        assert!(waits, "the drop did not wait for the publish");
        assert!(passed, "an insert waited behind the drop for the publish");
    }

    /// Storage GC, a purge and a restore take the row `FOR UPDATE`. A GC pass
    /// that got it during the write would delete the object just written. A row
    /// that stays is there for the handler's upsert, whatever the bytes.
    #[tokio::test]
    async fn a_trashed_row_cannot_be_collected_during_the_write_6972() {
        for (trashed, bytes) in [
            (TrashedRow::Released(&RepositoryFormat::Hex), OLD),
            (TrashedRow::Stays, OLD),
            (TrashedRow::Stays, NEW),
        ] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            let id = rig.seed(rig.repo.id, &rig.key, OLD, true).await;
            let checksum = sha(bytes);
            let art = rig.artifact(PATH, &rig.key, (bytes, &checksum));
            let publish = rig
                .begin(rules(trashed), &[(&art).into()])
                .await
                .expect("claimed");
            let collect = || {
                sqlx::query("SELECT id FROM artifacts WHERE id = $1 FOR UPDATE NOWAIT")
                    .bind(id)
                    .fetch_optional(&rig.pool)
            };
            let during = collect().await.is_err();
            let _: Result<(), Response> = publish.finish(Err(INJECTED.into_response())).await;
            let after = collect().await.expect("the publish is over");
            rig.stop().await;
            assert!(during, "the row was free to collect during the publish");
            assert!(after.is_some(), "the row is gone");
        }
    }

    #[tokio::test]
    async fn one_version_is_published_once_at_any_path_6972() {
        for (identity, one, other) in [
            (VersionIdentity::Exact, ("pkg", "1.0.0"), ("PKG", "1.0.0")),
            (
                VersionIdentity::Composer,
                ("pkg", "v1.0.0"),
                ("pkg", "1.0.0"),
            ),
            (
                VersionIdentity::SemverIgnoringBuild,
                ("pkg", "1.0.0+a"),
                ("pkg", "1.0.0+b"),
            ),
        ] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            let spelled = |(name, version)| {
                rules(TrashedRow::Released(&RepositoryFormat::Hex)).unique(PublishIdentity {
                    name,
                    version,
                    release: Some(identity),
                })
            };
            let checksum = sha(NEW);
            let other_key = format!("{}.other", rig.key);
            let one_art = NewArtifact {
                name: one.0,
                version: one.1,
                ..rig.artifact(PATH, &rig.key, (NEW, &checksum))
            };
            let other_art = NewArtifact {
                name: other.0,
                version: other.1,
                ..rig.artifact("other/pkg.bin", &other_key, (NEW, &checksum))
            };
            let mut first = rig
                .begin(spelled(one), &[(&one_art).into()])
                .await
                .expect("claimed");
            first
                .put_bytes(&rig.key, Bytes::from_static(NEW))
                .await
                .expect("written");
            let id = first.insert_published(one_art).await.expect("inserted");
            let targets = [(&other_art).into()];
            let (second, ()) = tokio::join!(rig.begin(spelled(other), &targets), async {
                rig.until_blocked_by(first.tx().expect("open")).await;
                first.finish(Ok(())).await.expect("committed");
            });
            let (rows, _) = rig.stop().await;
            let second = match second {
                Ok(_) => panic!("{identity:?}: {other:?} was accepted beside {one:?}"),
                Err(response) => refusal(response).await,
            };
            let taken = (StatusCode::CONFLICT, "taken".to_string());
            assert_eq!(second, taken, "{identity:?}");
            assert_eq!(rows, vec![(id, false, sha(NEW))], "{identity:?}");
        }
    }

    /// A deleted version stays taken under every spelling, in the trash and
    /// after storage GC. Its own bytes come back at its own path only.
    #[tokio::test]
    async fn a_deleted_version_is_refused_at_another_path_6972() {
        for (identity, name, version) in [
            (VersionIdentity::Exact, "PKG", "1.0.0"),
            (VersionIdentity::Composer, "pkg", "v1.0"),
            (VersionIdentity::SemverIgnoringBuild, "pkg", "1.0.0+b"),
        ] {
            for collected in [false, true] {
                let Some(rig) = Rig::new("filesystem", 4).await else {
                    return;
                };
                rig.seed(rig.repo.id, &rig.key, OLD, true).await;
                if collected {
                    rig.collect_trash().await;
                }
                let checksum = sha(OLD);
                let other_key = format!("{}.other", rig.key);
                let art = rig.artifact("other/pkg.bin", &other_key, (OLD, &checksum));
                let released = rules(TrashedRow::Released(&RepositoryFormat::Hex));
                let spelled = released.unique(PublishIdentity {
                    name,
                    version,
                    release: Some(identity),
                });
                let refused = match rig.begin(spelled, &[(&art).into()]).await {
                    Ok(_) => None,
                    Err(response) => Some(refusal(response).await),
                };
                rig.stop().await;
                let case = format!("{identity:?}, collected: {collected}");
                let Some((status, body)) = refused else {
                    panic!("{case}: {name} {version} was accepted");
                };
                assert_eq!(status, StatusCode::CONFLICT, "{case}: {body}");
                let want = if collected {
                    release_ledger::reserved_release_message(PATH)
                } else {
                    super::super::TRASHED_VERSION_MESSAGE.to_string()
                };
                assert!(body.contains(&want), "{case}: {body}");
            }
        }
    }

    #[tokio::test]
    async fn a_writer_that_takes_no_lock_gets_the_formats_conflict_6972() {
        let Some(rig) = Rig::new("filesystem", 4).await else {
            return;
        };
        let checksum = sha(NEW);
        let art = rig.artifact(PATH, &rig.key, (NEW, &checksum));
        let mut publish = rig
            .begin(replacing(true), &[(&art).into()])
            .await
            .expect("claimed");
        publish
            .put_bytes(&rig.key, Bytes::from_static(NEW))
            .await
            .expect("written");
        let id = rig.seed(rig.repo.id, "hex/elsewhere", OLD, false).await;
        let inserted = publish.insert_published(art).await;
        let refused = match publish.finish(inserted).await {
            Ok(_) => panic!("inserted over a live row"),
            Err(response) => refusal(response).await,
        };
        let left = rig.stop().await;
        assert_eq!(refused, (StatusCode::CONFLICT, "taken".to_string()));
        assert_eq!(left, (vec![(id, false, sha(OLD))], None));
    }

    /// A writer that takes no lock puts a row at the path after every purge: a
    /// trashed one keeps the publish trying, but not for ever, and a live one
    /// ends it. The purged row's object goes unless a row still names it.
    #[tokio::test]
    async fn a_path_that_is_taken_again_after_the_purge_6972() {
        for (trashed, key, status, object) in [
            (true, None, StatusCode::SERVICE_UNAVAILABLE, Some(OLD)),
            (false, Some("hex/elsewhere"), StatusCode::CONFLICT, None),
        ] {
            let Some(rig) = Rig::new("filesystem", 4).await else {
                return;
            };
            rig.seed(rig.repo.id, &rig.key, OLD, true).await;
            let key = key.unwrap_or(&rig.key);
            let insert = format!(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, is_deleted) \
                 VALUES (OLD.repository_id, OLD.path, OLD.name, OLD.version, OLD.size_bytes, \
                 OLD.checksum_sha256, OLD.content_type, '{key}', {trashed});"
            );
            let trigger = rig.on_row(("TRIGGER", "DELETE", "", "OLD"), &insert).await;
            let published = rig.publish(replacing(true), NEW, Fails::Never).await;
            rig.drop_trigger(&trigger).await;
            let (rows, stored) = rig.stop().await;
            let (answered, body) = published.expect_err("the path is taken");
            assert_eq!(answered, status, "{body}");
            assert_eq!(rows.len(), 1);
            assert_eq!(stored.as_deref(), object, "trashed: {trashed}");
        }
    }
}
