//! Migration worker - handles background migration processing.
//!
//! This worker processes migration jobs asynchronously, handling:
//! - Artifact downloads and uploads
//! - Checksum verification
//! - Progress tracking
//! - Checkpoint saving for resumability

use crate::models::migration::{path_is_excluded, MigrationItemType, MigrationJobStatus};
use crate::services::artifact_service::ArtifactService;
use crate::services::artifactory_client::ArtifactoryClient;
use crate::services::migration_service::{
    ConflictType, MigrationError, MigrationService, RepositoryType, SourceView,
};
use crate::services::opensearch_service::{ArtifactDocument, OpenSearchService};
use crate::services::source_registry::SourceRegistry;
use crate::storage::{StorageBackend, StorageLocation, StorageRegistry};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Configuration for the migration worker
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// Number of concurrent artifact transfers
    pub concurrency: usize,
    /// Delay between requests in milliseconds (for throttling)
    pub throttle_delay_ms: u64,
    /// Maximum retries for failed transfers
    pub max_retries: u32,
    /// Batch size for artifact listing
    pub batch_size: i64,
    /// Whether to verify checksums after transfer
    pub verify_checksums: bool,
    /// Dry-run mode - preview changes without making them
    pub dry_run: bool,
    /// Keep the source's creation and last-download dates (#6519)
    pub import_source_timestamps: bool,
    /// Filesystem base under which streamed artifact bodies are spilled while
    /// checksums are computed and before the storage put. This MUST live on
    /// the same durable volume as `STORAGE_PATH` (not the pod's ephemeral
    /// `/tmp`); otherwise a multi-GiB Maven JAR fills `/tmp` and triggers
    /// Kubernetes pod eviction (issue #1608, same class as the incus upload
    /// fix #1622). When empty, the OS temp dir is used as a fallback so unit
    /// tests and `WorkerConfig::default()` callers keep working.
    pub staging_path: String,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            concurrency: 4,
            throttle_delay_ms: 100,
            max_retries: 3,
            // AQL default page size. Kept at 1000 (Artifactory's typical
            // ceiling) so a single page can cover most repositories without
            // hammering the source API. The migration worker still paginates
            // through as many pages as needed to enumerate every artifact.
            batch_size: 1000,
            verify_checksums: true,
            dry_run: false,
            import_source_timestamps: false,
            // Empty => fall back to the OS temp dir. Production call sites
            // override this with `STORAGE_PATH` so spills land on the durable
            // storage volume rather than the pod's ephemeral `/tmp`.
            staging_path: String::new(),
        }
    }
}

/// Resolve the directory under which streamed artifact bodies are spilled and
/// ensure it exists.
///
/// When `staging_path` is non-empty it is used verbatim as the spill base and
/// created (recursively) if missing — mirroring the scanner's
/// `create_dir_all` + `NamedTempFile::new_in` convention so multi-GiB
/// artifacts spill onto the durable `STORAGE_PATH` volume instead of the pod's
/// ephemeral `/tmp` (issue #1608, cf. incus fix #1622). When it is empty
/// (e.g. `WorkerConfig::default()` in unit tests) the OS temp dir is returned
/// unchanged, preserving the historical `NamedTempFile::new()` behavior.
///
/// Returns the base directory in which a `NamedTempFile` should be created.
async fn resolve_migration_staging_dir(
    staging_path: &str,
) -> Result<std::path::PathBuf, MigrationError> {
    if staging_path.is_empty() {
        return Ok(std::env::temp_dir());
    }
    let base = std::path::PathBuf::from(staging_path);
    tokio::fs::create_dir_all(&base).await.map_err(|e| {
        MigrationError::StorageError(format!(
            "Failed to create migration staging dir {}: {e}",
            base.display()
        ))
    })?;
    Ok(base)
}

/// Maximum number of AQL pages a single repository migration is allowed to
/// fetch. Acts as a safety guard against an infinite pagination loop if the
/// source API misbehaves (for example, by always returning a full page of
/// results regardless of offset). At the default batch size of 1000 this
/// still lets a single repository contain up to 100 million artifacts.
pub(crate) const MAX_ARTIFACT_PAGES: usize = 100_000;

/// Decide whether artifact pagination should continue after processing a
/// page. The Artifactory AQL `range.total` field reports the number of rows
/// in the current page (not the overall result set), so the termination
/// decision must be based on page shape, not on a running total.
///
/// Only an empty page ends the listing. A short page is not proof of the
/// end: Artifactory returned 999 rows for a `limit(1000)` first page of a
/// repository with far more files behind it, and stopping there left the
/// rest of the repository unlisted, so its tags were never migrated and no
/// item was ever recorded as failed or skipped. The cost is one extra,
/// empty request per repository. The Nexus client serves that request from
/// its exhausted cursor without an HTTP call.
///
/// Returns `true` when the caller should fetch the next page, `false` when
/// the enumeration is complete.
pub(crate) fn should_fetch_next_page(page_len: usize) -> bool {
    page_len > 0
}

/// Whether a resolved destination repository should have its member artifacts
/// physically transferred from the source.
///
/// A virtual repository (Nexus `group`) only *aggregates* its members — it owns
/// no bytes of its own. When the source is Nexus, the group endpoint serves the
/// aggregated member components, so transferring against a virtual repo would
/// download those member bytes and duplicate them into the virtual repo's
/// storage (issue #2821, a regression of the #2783 member-correlation work).
/// Local destinations own their artifacts and must still be transferred.
///
/// What a remote (Nexus `proxy`) repository holds is a cache of its upstream,
/// and is transferred only with `include_cached_remote` (#7687).
///
/// The repo is still provisioned and its membership still correlated; only the
/// artifact transfer is gated.
pub(crate) fn should_transfer_artifacts(
    repo_type: RepositoryType,
    include_cached_remote: bool,
) -> bool {
    match repo_type {
        RepositoryType::Local => true,
        RepositoryType::Remote => include_cached_remote,
        RepositoryType::Virtual => false,
    }
}

/// Source vs destination repo key for one repo's transfer. They differ only
/// when the job renames a repo (`repo_mappings`); otherwise both hold the same
/// key. Read the source registry by `source`, write Artifact Keeper by `target`.
struct RepoKeys {
    source: String,
    target: String,
}

/// Outcome of processing one repository's artifacts.
///
/// `Interrupted` propagates a pause/cancel observed between artifacts up to
/// the job loop, which must stop without writing a terminal status. Before
/// the two cases were distinguished, a mid-repository pause returned the same
/// `Ok` as a fully drained listing and the job walked on to stamp the paused
/// job Completed (issue #3380).
#[derive(Debug)]
enum RepoProcessOutcome {
    /// The repository's artifact listing was drained to the end.
    Completed,
    /// A pause/cancel request stopped processing mid-listing.
    Interrupted,
}

/// Conflict resolution strategy
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictResolution {
    /// Skip if artifact exists with same checksum
    Skip,
    /// Overwrite existing artifact
    Overwrite,
    /// Rename with suffix (e.g., file_1.jar)
    Rename,
}

impl ConflictResolution {
    /// Parse from string representation
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "overwrite" => Self::Overwrite,
            "rename" => Self::Rename,
            _ => Self::Skip,
        }
    }
}

/// Progress update message
#[derive(Debug, Clone)]
pub struct ProgressUpdate {
    pub job_id: Uuid,
    pub completed: i32,
    pub failed: i32,
    pub skipped: i32,
    pub transferred_bytes: i64,
    pub current_item: Option<String>,
    pub status: MigrationJobStatus,
}

/// Migration worker for processing migration jobs
pub struct MigrationWorker {
    db: PgPool,
    migration_service: MigrationService,
    storage_registry: Arc<StorageRegistry>,
    config: WorkerConfig,
    cancel_token: CancellationToken,
    /// The process shutdown token `cancel_token` was derived from. When it
    /// fired, the run stops as `paused`, not `cancelled`, so `/resume` can
    /// finish it on another replica (#6253).
    shutdown_token: CancellationToken,
    /// Fired when the worker's claim on the job row was lost: the janitor
    /// paused the job, or another worker took it over (#6305). The spawner
    /// also cancels `cancel_token` then, so the run stops right away; this
    /// token tells the interruption exit not to write a status onto a row
    /// that is no longer this worker's.
    claim_lost: CancellationToken,
    /// Optional search backend. When present, every imported artifact is
    /// indexed into OpenSearch as it commits so migrated content is
    /// searchable/visible without waiting for a manual or startup reindex
    /// (#2784). Best-effort by contract: indexing failures are logged and
    /// never fail a migration item.
    search_service: Option<Arc<OpenSearchService>>,
    /// Optional event bus, so a row this worker retires emits
    /// `artifact.deleted` as a delete does (#6581).
    event_bus: Option<Arc<crate::services::event_bus::EventBus>>,
    /// Optional Cargo sparse-index cache, so retiring a crate row drops its
    /// cached index file as a delete does (#6581).
    index_cache: Option<crate::api::IndexCache>,
    /// Optional scanner, so an imported artifact is scanned in a target that
    /// scans uploads (#7403). `None` skips only that step
    scanner: Option<Arc<crate::services::scanner_service::ScannerService>>,
    /// Repositories this run retired rows in, whose delete steps are owed
    /// and run once at the end of the job (#6581).
    fanout_debt: std::sync::Mutex<std::collections::BTreeSet<Uuid>>,
}

impl MigrationWorker {
    /// Create a new migration worker
    pub fn new(
        db: PgPool,
        storage_registry: Arc<StorageRegistry>,
        config: WorkerConfig,
        cancel_token: CancellationToken,
    ) -> Self {
        let migration_service = MigrationService::new(db.clone());
        Self {
            db,
            migration_service,
            storage_registry,
            config,
            cancel_token,
            shutdown_token: CancellationToken::new(),
            claim_lost: CancellationToken::new(),
            search_service: None,
            event_bus: None,
            index_cache: None,
            scanner: None,
            fanout_debt: std::sync::Mutex::new(std::collections::BTreeSet::new()),
        }
    }

    /// Attach the Cargo sparse-index cache the delete steps of retired rows
    /// invalidate (#6581). `None` skips only that step.
    pub fn with_index_cache(mut self, index_cache: Option<crate::api::IndexCache>) -> Self {
        self.index_cache = index_cache;
        self
    }

    /// Attach the scanner an imported artifact is scanned with (#7403)
    pub fn with_scanner(
        mut self,
        scanner: Option<Arc<crate::services::scanner_service::ScannerService>>,
    ) -> Self {
        self.scanner = scanner;
        self
    }

    /// Remember that `repository_id` owes delete steps (#6581).
    fn note_fanout_debt(&self, repository_id: Uuid) {
        if let Ok(mut debt) = self.fanout_debt.lock() {
            debt.insert(repository_id);
        }
    }

    /// Run the delete steps every retirement of this run recorded (#6581),
    /// once per repository. Best-effort; what fails stays pending for the
    /// next lifecycle tick.
    pub(crate) async fn finish_fanout_debt(&self) {
        let repositories: Vec<Uuid> = match self.fanout_debt.lock() {
            Ok(mut debt) => std::mem::take(&mut *debt).into_iter().collect(),
            Err(_) => return,
        };
        let derived = self.derived_state();
        for repository_id in repositories {
            crate::services::lifecycle_service::finish_pending_fanouts_of(
                &self.db,
                &derived,
                repository_id,
            )
            .await;
        }
    }

    /// Attach the event bus the delete steps of retired rows publish
    /// `artifact.deleted` on (#6581). `None` skips only that step.
    pub fn with_event_bus(
        mut self,
        event_bus: Option<Arc<crate::services::event_bus::EventBus>>,
    ) -> Self {
        self.event_bus = event_bus;
        self
    }

    /// The services the delete steps of retired rows reach (#6581).
    fn derived_state(&self) -> crate::services::lifecycle_service::SweepDerivedState {
        crate::services::lifecycle_service::SweepDerivedState::new(
            Some(self.storage_registry.clone()),
            self.search_service.clone(),
            self.event_bus.clone(),
            self.index_cache.clone(),
        )
    }

    /// Write the job row only while it still carries `claim_token`, the
    /// worker's claim (#6305): the progress, totals, warning and final status
    /// writes are all guarded by it, so a worker whose job was taken over
    /// cannot write onto the new owner's row before its claim renewal
    /// reports the loss.
    pub fn with_claim_token(mut self, claim_token: Option<Uuid>) -> Self {
        self.migration_service = self.migration_service.with_claim_token(claim_token);
        self
    }

    /// Record the token that fires when this worker's claim on the job row
    /// is lost (#6305).
    pub fn with_claim_lost_token(mut self, claim_lost: CancellationToken) -> Self {
        self.claim_lost = claim_lost;
        self
    }

    /// Record the process shutdown token the worker's `cancel_token` is a
    /// child of (#6253).
    pub fn with_shutdown_token(mut self, shutdown_token: CancellationToken) -> Self {
        self.shutdown_token = shutdown_token;
        self
    }

    /// Attach an OpenSearch service so imported artifacts are indexed for
    /// full-text search as they are migrated (#2784). Returns `self` for
    /// builder-style chaining at the call site; passing `None` is a no-op and
    /// leaves migration behaving exactly as before (e.g. when the deployment
    /// has no OpenSearch configured).
    pub fn with_search_service(mut self, search_service: Option<Arc<OpenSearchService>>) -> Self {
        self.search_service = search_service;
        self
    }

    /// Best-effort index of a just-committed migrated artifact into
    /// OpenSearch (#2784).
    ///
    /// No-op when no search backend is attached. Loads the artifact's live
    /// row joined with its repository (matching the fields the live index
    /// path and `full_reindex_artifacts` use, including the repository's
    /// canonical `format`) and upserts the document. Any failure — the row
    /// having been concurrently removed, or the search cluster being
    /// unavailable — is logged and swallowed so migration never fails an
    /// item whose content already committed.
    async fn index_migrated_artifact(&self, repository_id: Uuid, path: &str) {
        let Some(search) = self.search_service.clone() else {
            return;
        };

        let row = match self.migrated_index_row(repository_id, path).await {
            Ok(Some(row)) => row,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(
                    repository_id = %repository_id,
                    path = %path,
                    error = %e,
                    "Failed to load migrated artifact for OpenSearch indexing"
                );
                return;
            }
        };

        let doc = ArtifactDocument {
            id: row.id.to_string(),
            name: row.name,
            path: row.path,
            version: row.version,
            format: row.format,
            repository_id: repository_id.to_string(),
            repository_key: row.repository_key,
            repository_name: row.repository_name,
            content_type: row.content_type,
            size_bytes: row.size_bytes,
            download_count: row.download_count,
            is_public: row.is_public,
            created_at: row.created_at.timestamp(),
        };

        if let Err(e) = search.index_artifact(&doc).await {
            tracing::warn!(
                artifact_id = %doc.id,
                "Failed to index migrated artifact in OpenSearch: {e}"
            );
        }
    }

    /// The live row a migrated artifact is indexed from, with the download
    /// count the search document carries.
    async fn migrated_index_row(
        &self,
        repository_id: Uuid,
        path: &str,
    ) -> Result<Option<MigratedArtifactIndexRow>, sqlx::Error> {
        sqlx::query_as(
            r#"
            SELECT
                a.id,
                a.name,
                a.path,
                a.version,
                a.content_type,
                a.size_bytes,
                a.created_at,
                CASE WHEN $3 THEN (SELECT COUNT(*) FROM download_statistics ds
                                   WHERE ds.artifact_id = a.id AND ds.user_agent IS DISTINCT FROM $4)
                     ELSE 0 END AS download_count,
                r.key AS repository_key,
                r.name AS repository_name,
                r.format::text AS format,
                r.is_public
            FROM artifacts a
            INNER JOIN repositories r ON a.repository_id = r.id
            WHERE a.repository_id = $1 AND a.path = $2 AND a.is_deleted = false
            LIMIT 1
            "#,
        )
        .bind(repository_id)
        .bind(path)
        // Only an imported last-download marker gives a migrated row a count
        // (#6519), so a migration without it indexes 0 as before
        .bind(self.config.import_source_timestamps)
        // The imported last-download marker is a date, not a download
        .bind(SOURCE_LAST_DOWNLOADED_AGENT)
        .fetch_optional(&self.db)
        .await
    }

    async fn storage_for_repo(
        &self,
        repo_key: &str,
    ) -> Result<Arc<dyn StorageBackend>, MigrationError> {
        let row: Option<(String, String)> =
            sqlx::query_as("SELECT storage_backend, storage_path FROM repositories WHERE key = $1")
                .bind(repo_key)
                .fetch_optional(&self.db)
                .await?;

        let (backend, path) = row.ok_or_else(|| {
            MigrationError::StorageError(format!(
                "Repository '{}' not found while resolving storage backend",
                repo_key
            ))
        })?;

        self.storage_registry
            .backend_for(&StorageLocation { backend, path })
            .map_err(|e| MigrationError::StorageError(e.to_string()))
    }

    /// Get a reference to the database pool
    pub fn db_ref(&self) -> &PgPool {
        &self.db
    }

    /// Process a migration job
    pub async fn process_job(
        &self,
        job_id: Uuid,
        client: Arc<dyn SourceRegistry>,
        conflict_resolution: ConflictResolution,
        progress_tx: Option<mpsc::Sender<ProgressUpdate>>,
    ) -> Result<(), MigrationError> {
        let outcome = self
            .process_job_items(job_id, client, conflict_resolution, progress_tx)
            .await;
        // #6581: the delete steps of the rows the job retired, once for the
        // job (each retirement recorded its debt in its own transaction).
        self.finish_fanout_debt().await;
        outcome
    }

    /// [`Self::process_job`] without the closing fan-out.
    async fn process_job_items(
        &self,
        job_id: Uuid,
        client: Arc<dyn SourceRegistry>,
        conflict_resolution: ConflictResolution,
        progress_tx: Option<mpsc::Sender<ProgressUpdate>>,
    ) -> Result<(), MigrationError> {
        tracing::info!(job_id = %job_id, "Starting migration job processing");

        // Get job details
        let job: (serde_json::Value,) =
            sqlx::query_as("SELECT config FROM migration_jobs WHERE id = $1")
                .bind(job_id)
                .fetch_one(&self.db)
                .await?;

        // Never discard selection, mappings or approvals on a decoding error.
        let config: crate::models::migration::MigrationConfig = serde_json::from_value(job.0)
            .map_err(|_| MigrationError::ConfigError("Invalid migration configuration".into()))?;
        let include_artifacts = true;
        let include_metadata = true;
        let repos = config.include_repos.clone();
        let date_from = config.date_from.map(|dt| dt.to_rfc3339());
        let date_to = config.date_to.map(|dt| dt.to_rfc3339());

        if date_from.is_some() || date_to.is_some() {
            tracing::info!(
                job_id = %job_id,
                date_from = ?date_from,
                date_to = ?date_to,
                "Migration job will process only artifacts in the requested date window"
            );
        }

        // Claim the job for this run. `start_migration` sets `running` and then
        // spawns this task detached, so an operator cancel can land in between;
        // an unguarded flip back to `running` here undid it, and the guarded
        // finalize then had a `running` row in front of it and stamped the
        // cancelled job `completed` (#3510). If the job was stopped first there
        // is nothing to do — returning before the source is contacted also
        // means a cancelled migration transfers no artifacts.
        if !self.migration_service.claim_job_running(job_id).await? {
            tracing::info!(
                job_id = %job_id,
                "Migration job was paused or cancelled before the worker started; not running it"
            );
            return Ok(());
        }

        // The run owns the discovered totals from here on: they are rebuilt
        // page by page below and republished absolutely, and `flush_job_counters`
        // publishes them once more on the way out, so an assessment's pre-run
        // estimate or a previous run's figures cannot survive this run.
        //
        // They are deliberately NOT cleared here. The counters restart at zero
        // every run but the row's do not — a resumed job still carries the
        // completed_items of the pass that was paused — so zeroing the
        // denominator up front republished exactly the symptom this fixes
        // ("73/0 items, 0%") for as long as the first source listing takes.
        // Overwriting a stale denominator one page later is the smaller error
        // of the two, and the run-end publish covers a run that enumerates
        // nothing at all.
        let mut total_completed = 0i32;
        let mut total_failed = 0i32;
        let mut total_skipped = 0i32;
        let mut total_transferred = 0i64;
        let mut total_discovered = 0i32;
        let mut total_discovered_bytes = 0i64;

        // Provision destination repositories before transferring artifacts.
        //
        // Without this step, `transfer_artifact` looks up the destination
        // repository row inside an `if let Some(...) = repo_id` and silently
        // skips the `INSERT INTO artifacts` when the lookup misses. The job
        // then reports "completed" with bytes in CAS but no addressable
        // entries in the registry — silent data loss.
        //
        // We fetch the source-side repository list once, then for each repo
        // requested by the job ensure a destination row exists with the same
        // key. Conflicts (existing repo with same key but different type or
        // format) are logged and the source repo is skipped so the rest of
        // the job can still make progress.
        //
        // `list_repositories` returns `ArtifactoryError`; the `?` converts via
        // `MigrationError::from(ArtifactoryError)` on the existing `#[from]` impl.
        // NOTE: total_failed below is incremented per *repo* during
        // provisioning (missing-from-source, unsupported config, conflict,
        // create_repository failure). A skipped repo with N artifacts
        // contributes 1 to failed, not N. determine_final_status only
        // checks failed > 0 && completed == 0, so the final job status is
        // still correct, but the operator-facing failed count understates
        // impact. Per-artifact accounting would require listing the
        // source repo's artifacts before deciding to skip — deferred.
        let source_repos = client.list_repositories().await.map_err(|e| {
            tracing::error!(
                job_id = %job_id, error = %e,
                "Failed to list source repositories; aborting provisioning pre-pass",
            );
            e
        })?;
        let mut plan = resolve_repos_for_provisioning(&repos, &source_repos);
        let excluded_repos = apply_repo_exclusions(&mut plan, &config);
        if !excluded_repos.is_empty() {
            tracing::info!(
                job_id = %job_id, repos = ?excluded_repos,
                "Leaving out the repositories named in exclude_repos",
            );
        }
        // Honor any source -> target repo renames before provisioning destinations,
        // so the conflict pre-pass below reuses the renamed repo instead of the source.
        if let Err(why) = apply_repo_mappings(&mut plan.resolved, &config.repo_mappings) {
            tracing::error!(job_id = %job_id, error = %why, "Invalid repo_mappings; aborting job");
            return Err(MigrationError::ConfigError(why));
        }
        use crate::services::migration_service::check_destination;
        let mut approvals = config.approved_destinations.clone();
        if !self.config.dry_run {
            // Validate the entire plan before provisioning even its first new
            // destination. Resuming a job runs this preflight again.
            use crate::services::migration_service::{destination_states, verify_destination};
            let (sources, targets): (Vec<_>, Vec<_>) = plan
                .resolved
                .iter()
                .map(|r| (r.source_key.clone(), r.target_key.clone()))
                .unzip();
            let states: std::collections::HashMap<_, _> =
                destination_states(&self.db, &sources, &targets)
                    .await?
                    .into_iter()
                    .map(|row| (row.source_key.clone(), row))
                    .collect();
            for source in sources {
                verify_destination(&source, states.get(&source), approvals.get(&source), true)?;
            }
        }
        for missing_key in &plan.missing {
            tracing::error!(
                job_id = %job_id, repo = %missing_key,
                "Source repository not found in source registry; skipping",
            );
            total_failed += 1;
        }
        for unsupported in &plan.unsupported {
            tracing::error!(
                job_id = %job_id, repo = %unsupported.repo_key, error = %unsupported.reason,
                "Failed to prepare repository migration config; skipping",
            );
            total_failed += 1;
        }

        // (RepoKeys, package_type). source/target differ only for renamed repos
        // (repo_mappings); package_type is threaded into
        // process_repository_artifacts so the INSERT can populate name+version
        // using format-aware filename parsing (see artifact_metadata module).
        let mut repos_to_process: Vec<(RepoKeys, String)> = Vec::with_capacity(plan.resolved.len());
        // Virtual (Nexus `group`) repos whose membership still needs to be
        // correlated to the migrated AK members. Collected here and wired up
        // *after* the whole provisioning loop so every possible member repo
        // already exists, regardless of source ordering (issue #2783).
        let mut virtual_members_to_wire: Vec<(String, String, Vec<String>)> = Vec::new();
        // Count repos that were successfully provisioned (reused or created),
        // including virtual repos that are provisioned but never transferred.
        // A group-only job therefore does not trip the "nothing to process"
        // warning below (issue #2821).
        let mut provisioned_repos: usize = 0;
        for migration_config in plan.resolved {
            if migration_config.repo_type == RepositoryType::Virtual
                && !migration_config.members.is_empty()
            {
                // `members` are SOURCE-side names. `correlate_virtual_repo_members`
                // resolves each one with `SELECT id FROM repositories WHERE key
                // = $1`, which only works while target_key == source_key. Once a
                // member is renamed, that lookup misses and the member is dropped
                // with a warning -- the migrated group ends up empty, which is
                // exactly the failure #2783 fixed. Worse, if an unrelated repo
                // already occupies the source key, the lookup resolves to IT and
                // the group aggregates a repository that was never part of it.
                // Translate to target names here, where the mapping is known.
                let mapped_members: Vec<String> = migration_config
                    .members
                    .iter()
                    .map(|m| {
                        config
                            .repo_mappings
                            .get(m)
                            .cloned()
                            .unwrap_or_else(|| m.clone())
                    })
                    .collect();
                virtual_members_to_wire.push((
                    migration_config.source_key.clone(),
                    migration_config.target_key.clone(),
                    mapped_members,
                ));
            }
            // Skip if a repo with the same key already exists with a
            // compatible type+format; recreate would be ambiguous and
            // potentially destructive. Surface incompatible matches as an
            // error so the operator can resolve manually.
            let conflict = self
                .migration_service
                .check_repository_conflict(
                    &migration_config.target_key,
                    migration_config.repo_type,
                    &migration_config.package_type,
                )
                .await?;
            if conflict.has_conflict {
                match conflict.conflict_type {
                    Some(ConflictType::SameKey) => {
                        if !self.config.dry_run {
                            check_destination(
                                &self.db,
                                &migration_config.source_key,
                                &migration_config.target_key,
                                approvals.get(&migration_config.source_key),
                                false,
                            )
                            .await?;
                        }
                        // A rename lands in a repo the operator didn't name, so
                        // say whose artifacts are about to join it.
                        if migration_config.target_key != migration_config.source_key {
                            tracing::warn!(
                                job_id = %job_id,
                                repo = %migration_config.source_key,
                                target = %migration_config.target_key,
                                "repo_mappings target already exists; merging this \
                                 repository's artifacts into it",
                            );
                        }
                        provisioned_repos += 1;
                        tracing::info!(
                            job_id = %job_id, repo = %migration_config.target_key,
                            "Destination repository already exists with matching type+format; reusing",
                        );
                    }
                    Some(other) => {
                        tracing::error!(
                            job_id = %job_id, repo = %migration_config.target_key,
                            conflict = ?other,
                            message = %conflict.message,
                            "Destination repository conflict; skipping artifact transfer for this repo",
                        );
                        total_failed += 1;
                        continue;
                    }
                    None => {
                        // has_conflict=true with conflict_type=None is a
                        // contract violation in check_repository_conflict.
                        // Treat it as a conflict (don't silently route
                        // through the "other" arm) so the bug surfaces.
                        tracing::error!(
                            job_id = %job_id, repo = %migration_config.target_key,
                            message = %conflict.message,
                            "has_conflict=true but conflict_type=None; treating as conflict",
                        );
                        total_failed += 1;
                        continue;
                    }
                }
            } else if self.config.dry_run {
                // dry_run only gated the storage put, so previewing a rename
                // left the renamed repo behind, typo and all.
                provisioned_repos += 1;
                tracing::info!(
                    job_id = %job_id,
                    repo = %migration_config.target_key,
                    source = %migration_config.source_key,
                    format = %migration_config.package_type,
                    repo_type = ?migration_config.repo_type,
                    "Dry run: would provision destination repository",
                );
            } else {
                // Auto-provisioned repos inherit the server's default storage
                // backend; without this they fall back to the column default
                // `filesystem`, stranding cloud deployments' artifacts (#2336).
                let backend = self.storage_registry.default_backend();
                if approvals.contains_key(&migration_config.source_key) {
                    return Err(MigrationError::ConfigError(
                        "Approved destination disappeared".into(),
                    ));
                }
                match self
                    .migration_service
                    .provision_destination(
                        &migration_config,
                        &self.config.staging_path,
                        backend,
                        Some(job_id),
                    )
                    .await
                {
                    Ok((_, fingerprint)) => {
                        approvals.insert(migration_config.source_key.clone(), fingerprint);
                        provisioned_repos += 1;
                        tracing::info!(
                            job_id = %job_id, repo = %migration_config.target_key,
                            format = %migration_config.package_type,
                            repo_type = ?migration_config.repo_type,
                            "Provisioned destination repository",
                        );
                    }
                    Err(e) => {
                        tracing::error!(
                            job_id = %job_id, repo = %migration_config.target_key, error = %e,
                            "Failed to create destination repository; skipping",
                        );
                        total_failed += 1;
                        continue;
                    }
                }
            }

            // Virtual (Nexus `group`) repos aggregate their members and own no
            // bytes; transferring against them would download the aggregated
            // member components from the source and duplicate them into the
            // virtual repo's storage (issue #2821). The repo has already been
            // provisioned above and its membership is correlated below, so only
            // the artifact transfer is skipped here. The same goes for a remote
            // repository when the job leaves out cached files (#7687).
            if should_transfer_artifacts(migration_config.repo_type, config.include_cached_remote) {
                repos_to_process.push((
                    RepoKeys {
                        source: migration_config.source_key,
                        target: migration_config.target_key,
                    },
                    migration_config.package_type,
                ));
            } else if migration_config.repo_type == RepositoryType::Remote {
                tracing::info!(
                    job_id = %job_id, repo = %migration_config.target_key,
                    "Not transferring the cached files of a remote repository: \
                     include_cached_remote is off",
                );
            }
        }

        // Correlate virtual (Nexus `group`) repository membership now that every
        // destination repo has been provisioned. Each source member name is
        // resolved to the migrated AK repo and written into `virtual_repo_members`
        // in source order; members that never migrated are skipped (not written as
        // dangling references). Without this the migrated virtual repo has zero
        // members and both the API and the UI error out over it (issue #2783).
        for (source_key, virtual_key, member_names) in &virtual_members_to_wire {
            if self.config.dry_run {
                tracing::info!(
                    job_id = %job_id, repo = %virtual_key, members = ?member_names,
                    "Dry run: would correlate virtual repository members",
                );
                continue;
            }
            check_destination(
                &self.db,
                source_key,
                virtual_key,
                approvals.get(source_key),
                false,
            )
            .await?;
            match self
                .migration_service
                .correlate_virtual_repo_members(virtual_key, member_names)
                .await
            {
                Ok(outcome) => {
                    if outcome.skipped.is_empty() {
                        tracing::info!(
                            job_id = %job_id, repo = %virtual_key,
                            correlated = outcome.correlated,
                            "Correlated virtual repository members",
                        );
                    } else {
                        tracing::warn!(
                            job_id = %job_id, repo = %virtual_key,
                            correlated = outcome.correlated,
                            skipped = ?outcome.skipped,
                            "Correlated virtual repository members; some source members \
                             were not migrated and were skipped",
                        );
                    }
                }
                Err(e) => {
                    tracing::error!(
                        job_id = %job_id, repo = %virtual_key, error = %e,
                        "Failed to correlate virtual repository members; the migrated \
                         virtual repo may have no members",
                    );
                    total_failed += 1;
                }
            }
        }

        // Surface the no-op case explicitly. Without this, a job that ended
        // up with zero processable repos would walk straight to
        // `determine_final_status(0, 0) = Completed` and the operator would
        // see a "Completed 0/0" run with no log line explaining why — the
        // exact UX gap reported in issue #1901 before the `include_repos: []`
        // semantics were fixed. We still let the job finish normally so the
        // existing UI/state-machine contracts hold.
        if repos_to_process.is_empty() && provisioned_repos == 0 {
            tracing::warn!(
                job_id = %job_id,
                requested = repos.len(),
                source_repos = source_repos.len(),
                "No repositories available to migrate; the source listed none, every requested key was missing/unsupported, or every resolved candidate conflicted with an incompatible destination. Job will complete as a no-op."
            );
        }

        // Process each repository
        for (keys, package_type) in &repos_to_process {
            // Check for pause/cancel
            if self.cancel_token.is_cancelled() || self.is_paused(job_id).await? {
                self.halt_on_interrupt(
                    job_id,
                    total_discovered,
                    total_discovered_bytes,
                    total_completed,
                    total_failed,
                    total_skipped,
                    total_transferred,
                )
                .await?;
                return Ok(());
            }

            if include_artifacts {
                if !self.config.dry_run {
                    check_destination(
                        &self.db,
                        &keys.source,
                        &keys.target,
                        approvals.get(&keys.source),
                        false,
                    )
                    .await?;
                }
                // Storage is resolved for the destination (target) repo.
                let repo_storage = match self.storage_for_repo(keys.target.as_str()).await {
                    // A dry run doesn't create the destination, so there is no
                    // row to resolve. The handle is a placeholder: the artifact
                    // loop counts and moves on before reading or writing
                    // anything through it.
                    Err(_) if self.config.dry_run => self
                        .storage_registry
                        .backend_for(&StorageLocation {
                            backend: self.storage_registry.default_backend().to_string(),
                            path: self.config.staging_path.clone(),
                        })
                        .map_err(|e| MigrationError::StorageError(e.to_string()))?,
                    Ok(storage) => storage,
                    Err(e) => {
                        tracing::error!(repo = %keys.target, error = %e, "Failed to resolve repository storage");
                        continue;
                    }
                };

                match self
                    .process_repository_artifacts(
                        job_id,
                        client.clone(),
                        repo_storage,
                        keys,
                        package_type,
                        date_from.as_deref(),
                        date_to.as_deref(),
                        &config.exclude_paths,
                        conflict_resolution,
                        include_metadata,
                        &mut total_completed,
                        &mut total_failed,
                        &mut total_skipped,
                        &mut total_transferred,
                        &mut total_discovered,
                        &mut total_discovered_bytes,
                        progress_tx.clone(),
                    )
                    .await
                {
                    Ok(RepoProcessOutcome::Completed) => {
                        tracing::info!(repo = %keys.target, "Repository artifacts processed");
                    }
                    Ok(RepoProcessOutcome::Interrupted) => {
                        self.halt_on_interrupt(
                            job_id,
                            total_discovered,
                            total_discovered_bytes,
                            total_completed,
                            total_failed,
                            total_skipped,
                            total_transferred,
                        )
                        .await?;
                        return Ok(());
                    }
                    Err(e) => {
                        tracing::error!(repo = %keys.target, error = %e, "Failed to process repository");
                        // Continue with other repos
                    }
                }
            }
        }

        // Publish the run's counters before stamping a terminal status, so
        // the row a finished job leaves behind describes what the run did.
        // This run enumerated the whole source and re-classified everything it
        // found, so it is entitled to replace the row's figures outright — that
        // is what corrects an assessment estimate the content never matched.
        self.flush_job_counters(
            job_id,
            total_discovered,
            total_discovered_bytes,
            total_completed,
            total_failed,
            total_skipped,
            total_transferred,
            SourceView::Complete,
        )
        .await?;

        // Every write below is guarded by the claim, but a worker that was
        // taken over has nothing left to say about the job (#6305).
        if !self.migration_service.holds_claim(job_id).await? {
            tracing::warn!(
                job_id = %job_id,
                "Migration worker finished after another worker or the janitor took its claim; leaving the job row to them"
            );
            return Ok(());
        }

        // A run that walked repositories it was asked to migrate and moved no
        // counter at all is not evidence of success. It is what a source
        // whose listing quietly returned nothing looks like from the API:
        // `status: completed`, `failed_items: 0`, and nothing migrated
        // (#3590). Every enumerated artifact lands in exactly one of the three
        // counters, so all three at zero means the enumeration itself came
        // back empty for every repository in the job.
        //
        // `migration_jobs.status` has no value for this — `completed_with_errors`
        // means "some items failed", which is a different claim — so the
        // warning is recorded in `error_summary`, which the job endpoint
        // already returns, alongside a WARN log for whoever is tailing the
        // backend.
        if !repos_to_process.is_empty()
            && total_completed == 0
            && total_failed == 0
            && total_skipped == 0
        {
            let warning = format!(
                "Migration finished without processing a single artifact: {} \
                 repositor{} enumerated, 0 completed, 0 skipped, 0 failed. The \
                 source listing returned nothing for every repository in this \
                 job; treat this as a no-op, not a successful migration.",
                repos_to_process.len(),
                if repos_to_process.len() == 1 {
                    "y was"
                } else {
                    "ies were"
                },
            );
            tracing::warn!(
                job_id = %job_id,
                repositories = repos_to_process.len(),
                "Migration job completed without moving any per-item counter; \
                 the source enumeration returned nothing"
            );
            self.migration_service
                .record_job_warning(job_id, &warning)
                .await?;
        }

        // Update final status and stamp `finished_at`. The guarded write
        // skips paused/cancelled jobs, so a pause landing after the last
        // per-artifact check is not clobbered either (issue #3380).
        let final_status = determine_final_status(total_failed, total_completed);

        if !self
            .migration_service
            .finalize_job_status(job_id, final_status)
            .await?
        {
            // `rows_affected == 0` covers two distinct causes: the guard
            // skipped a row the operator already paused/cancelled, or the
            // job row was deleted mid-run. Name the one that happened
            // (#3498) — a stopped migration is diagnosed from these lines.
            match self.job_status(job_id).await?.as_deref() {
                Some(status) => {
                    tracing::info!(
                        job_id = %job_id,
                        status = %status,
                        "Migration stopped before finalization; leaving the operator's status in place"
                    );
                }
                None => {
                    tracing::info!(
                        job_id = %job_id,
                        "Migration job row deleted before finalization; nothing to finalize"
                    );
                }
            }
            return Ok(());
        }

        // Send final progress update
        if let Some(tx) = progress_tx {
            let _ = tx
                .send(ProgressUpdate {
                    job_id,
                    completed: total_completed,
                    failed: total_failed,
                    skipped: total_skipped,
                    transferred_bytes: total_transferred,
                    current_item: None,
                    status: final_status,
                })
                .await;
        }

        tracing::info!(
            job_id = %job_id,
            completed = total_completed,
            failed = total_failed,
            skipped = total_skipped,
            transferred_bytes = total_transferred,
            dry_run = self.config.dry_run,
            // `completed` is "would transfer" on a dry run; nothing was written.
            "Migration job completed"
        );

        Ok(())
    }

    /// Publish the run's discovered totals and in-memory counters to the job row.
    ///
    /// `process_repository_artifacts` flushes progress only after an item it
    /// actually transferred. Dry runs, items an earlier pass already completed
    /// and duplicates every `continue` before that write, so a job made
    /// entirely of them ran to completion with `completed_items` still at the
    /// zero the row was created with — `0/N` at 0%, the same "stuck at 0%" the
    /// reporter saw from the other side of the fraction, and the reason a
    /// dry run reported nothing (#3378). Every exit from `process_job`
    /// publishes once more so the row matches the run.
    ///
    /// The totals go out first: a reader landing between the two writes then
    /// sees a denominator that is too large rather than a numerator that is,
    /// so the fraction can only understate, never read past full.
    #[allow(clippy::too_many_arguments)]
    async fn flush_job_counters(
        &self,
        job_id: Uuid,
        discovered: i32,
        discovered_bytes: i64,
        completed: i32,
        failed: i32,
        skipped: i32,
        transferred: i64,
        view: SourceView,
    ) -> Result<(), MigrationError> {
        self.migration_service
            .update_job_totals(job_id, discovered, discovered_bytes, view)
            .await?;
        self.migration_service
            .update_job_progress(job_id, completed, failed, skipped, transferred, view)
            .await?;
        Ok(())
    }

    /// Stop the run because the operator paused or cancelled it.
    ///
    /// The three places that observe an interruption — the repository loop's
    /// own check, the per-artifact check inside
    /// `process_repository_artifacts` (via `RepoProcessOutcome::Interrupted`,
    /// issue #3380) and a fired cancellation token — all end the same way, so
    /// they share this exit. Which of pause/cancel stopped the run is decided
    /// by re-reading the job row, not by the in-process token: production
    /// never retains a handle to the token (#3498), so the operator's cancel
    /// reaches this worker only as the `cancelled` status `is_paused` matched
    /// on. Publishing first matters here for the same reason
    /// it matters at the end of a clean run: a run whose last items were skips
    /// or dry-run reports never reached the per-artifact flush, and a job the
    /// operator can resume should not show fewer items done than were done.
    #[allow(clippy::too_many_arguments)]
    async fn halt_on_interrupt(
        &self,
        job_id: Uuid,
        discovered: i32,
        discovered_bytes: i64,
        completed: i32,
        failed: i32,
        skipped: i32,
        transferred: i64,
    ) -> Result<(), MigrationError> {
        // A job another worker took over is no longer this worker's to write
        // to at all, counters included (#6305). The renewal's loss signal can
        // lag the takeover by up to one renewal interval, so ask the row.
        if !self.migration_service.holds_claim(job_id).await? {
            tracing::warn!(
                job_id = %job_id,
                "Migration worker stopped: another worker or the janitor now holds its claim on the job"
            );
            return Ok(());
        }

        // A Partial view: the run stopped part-way through enumerating, so its
        // counters describe less of the job than the row may already record.
        // They may advance the row, never replace it — publishing them
        // absolutely reset a resumed job's `completed_items` and
        // `transferred_bytes` to zero while the transfers they described were
        // still in `migration_items` and in the destination (#3510).
        self.flush_job_counters(
            job_id,
            discovered,
            discovered_bytes,
            completed,
            failed,
            skipped,
            transferred,
            SourceView::Partial,
        )
        .await?;

        // Checked before the shutdown pause and the cancel: a lost claim means
        // the row left `running` (the operator's status is already on it) or
        // another owner holds it, so neither may write a status (#6305).
        if self.claim_lost.is_cancelled() {
            tracing::warn!(
                job_id = %job_id,
                "Migration worker stopped: it lost its claim on the job"
            );
            return Ok(());
        }

        if self.shutdown_token.is_cancelled() {
            tracing::info!(job_id = %job_id, "Migration paused, the backend is shutting down");
            self.migration_service.pause_running_job(job_id).await?;
            return Ok(());
        }

        if self.cancel_token.is_cancelled() {
            // An in-process token cancel leaves no trace in the database (the
            // row still reads `running`), so the worker is the only writer of
            // the terminal state.
            tracing::info!(job_id = %job_id, "Migration cancelled by user");
            self.migration_service
                .update_job_status(job_id, MigrationJobStatus::Cancelled)
                .await?;
            return Ok(());
        }

        // The operator's pause/cancel is a status write this worker observed
        // through `is_paused`; nothing in production retains a handle to the
        // cancellation token (#3498), so the arm above cannot tell the two
        // apart. Re-read the row and log the transition that actually
        // happened instead of calling every database-driven stop a pause.
        // The terminal status itself was already written by the API handler
        // (`cancel_migration` / `pause_migration`), so there is nothing to
        // write here.
        match self.job_status(job_id).await?.as_deref() {
            Some("cancelled") => {
                tracing::info!(job_id = %job_id, "Migration cancelled by user");
            }
            Some("paused") => {
                tracing::info!(job_id = %job_id, "Migration paused by user");
            }
            // `is_paused` matched `paused` or `cancelled`, so any other
            // status means the row moved again between that check and this
            // read — a resume, most likely. Name what was actually read
            // rather than defaulting to "paused": guessing a cause the
            // worker did not observe is the whole bug this exit is fixing.
            Some(status) => {
                tracing::info!(
                    job_id = %job_id,
                    status = %status,
                    "Migration stopped; the job row changed status again before the worker read it"
                );
            }
            None => {
                tracing::info!(
                    job_id = %job_id,
                    "Migration job row deleted mid-run; stopping without a terminal write"
                );
            }
        }

        Ok(())
    }

    /// Process artifacts for a single repository
    #[allow(clippy::too_many_arguments)]
    async fn process_repository_artifacts(
        &self,
        job_id: Uuid,
        client: Arc<dyn SourceRegistry>,
        repo_storage: Arc<dyn StorageBackend>,
        keys: &RepoKeys,
        package_type: &str,
        date_from: Option<&str>,
        date_to: Option<&str>,
        exclude_paths: &[String],
        conflict_resolution: ConflictResolution,
        include_metadata: bool,
        completed: &mut i32,
        failed: &mut i32,
        skipped: &mut i32,
        transferred: &mut i64,
        discovered: &mut i32,
        discovered_bytes: &mut i64,
        progress_tx: Option<mpsc::Sender<ProgressUpdate>>,
    ) -> Result<RepoProcessOutcome, MigrationError> {
        // Read the source registry by source key (== target for unrenamed repos).
        let repo_key = keys.source.as_str();
        let mut offset = 0i64;
        let limit = self.config.batch_size.max(1);
        let mut pages_fetched = 0usize;
        // Artifactory applies the limit first and then drops the rows the
        // account cannot read. The offset counts only the rows it returned, so
        // after a short page the next one can start with rows already listed:
        // none is missed, some are seen twice (#7622).
        let mut rows_may_repeat = false;

        loop {
            // Safety guard: refuse to keep paginating forever if the source
            // API repeatedly returns full pages without advancing.
            if pages_fetched >= MAX_ARTIFACT_PAGES {
                tracing::warn!(
                    job_id = %job_id,
                    repo = %repo_key,
                    pages = pages_fetched,
                    "Reached MAX_ARTIFACT_PAGES while listing artifacts; stopping pagination"
                );
                break;
            }

            // List artifacts with pagination, optionally filtered to a date
            // window for incremental / delta migration runs.
            let mut artifacts = client
                .list_artifacts_with_date_filter(repo_key, offset, limit, date_from, date_to)
                .await?;
            for artifact in &mut artifacts.results {
                artifact.possible_duplicate |= rows_may_repeat;
            }
            // A call the source cut short on its fetch budget (#6260) has
            // walked its budget of upstream pages and is followed by a
            // pause/cancel check below, so it is not a runaway: counting it
            // would let a narrow date window over a large repository use up
            // the guard and end the walk early while reporting success.
            if !artifacts.incomplete {
                pages_fetched += 1;
            }

            let page_len = artifacts.results.len();
            rows_may_repeat |= !artifacts.incomplete && (page_len as i64) < limit;

            // A source that stopped on its per-call fetch budget (#6260) hands
            // back a short or empty page that is not the end of the listing.
            // The per-artifact pause/cancel check below never runs for an
            // empty one, so check here: a narrow date window over a large
            // Nexus repository can return many empty pages in a row.
            if artifacts.incomplete {
                if self.cancel_token.is_cancelled() || self.is_paused(job_id).await? {
                    return Ok(RepoProcessOutcome::Interrupted);
                }
                if page_len == 0 {
                    continue;
                }
            }

            if page_len == 0 {
                break;
            }

            // Excluded paths are not part of the job, so they leave the page
            // before anything counts them (#7614). `page_len` keeps the rows
            // the source returned: the cursor and the end of the listing go by
            // those.
            if !exclude_paths.is_empty() {
                artifacts.results.retain(|a| {
                    !path_is_excluded(exclude_paths, &build_artifact_path(&a.path, &a.name))
                });
                // The pause/cancel check below runs per artifact.
                if artifacts.results.is_empty()
                    && (self.cancel_token.is_cancelled() || self.is_paused(job_id).await?)
                {
                    return Ok(RepoProcessOutcome::Interrupted);
                }
            }

            // Publish what the source has yielded so far as the job's totals.
            // Neither AQL nor the Nexus component API reports a result-set
            // count, so a denominator is only knowable by enumeration, and the
            // job row's zero was being divided into forever (#3378). The price
            // of a running total is that the percentage can fall back when the
            // next page arrives; it is exact once enumeration ends. Items the
            // loop below skips without ever writing a `migration_items` row --
            // duplicates, dry runs -- still count here, because they are
            // counted in `skipped`/`completed` and the two sides must agree.
            *discovered += artifacts.results.len() as i32;
            *discovered_bytes += artifacts
                .results
                .iter()
                .map(|a| a.size.unwrap_or(0))
                .sum::<i64>();
            self.migration_service
                .update_job_totals(job_id, *discovered, *discovered_bytes, SourceView::Partial)
                .await?;

            for artifact in &artifacts.results {
                // Check for pause/cancel between artifacts
                if self.cancel_token.is_cancelled() || self.is_paused(job_id).await? {
                    return Ok(RepoProcessOutcome::Interrupted);
                }

                let artifact_path = build_artifact_path(&artifact.path, &artifact.name);

                let source_path = build_source_path(repo_key, &artifact_path);
                let size = artifact.size.unwrap_or(0);

                // The source's own generated index is not content: AK builds
                // it from the imported rows, and a copied one would be listed
                // as a bogus package (#2525).
                if is_source_generated_index(package_type, &artifact_path) {
                    tracing::debug!(
                        repo = %repo_key,
                        path = %artifact_path,
                        "Skipping the source's generated package index"
                    );
                    *skipped += 1;
                    continue;
                }

                // Keep sha256 and sha1 separate so verification can compare
                // each digest against the corresponding locally computed
                // value. Picking a single "checksum" field and computing
                // only sha256 locally would cause a false mismatch whenever
                // the source advertises only sha1 (issue #856).
                let expected_sha256 = artifact.sha256.clone();
                let expected_sha1 = artifact.actual_sha1.clone();
                // Prefer sha256 for bookkeeping/dedup since that is what
                // Artifact Keeper uses internally.
                let item_checksum = expected_sha256.clone().or_else(|| expected_sha1.clone());

                // Skip if already completed in THIS job (resume support within same job)
                if self.is_item_already_completed(job_id, &source_path).await? {
                    if artifact.possible_duplicate {
                        // The source listed this row twice in one walk
                        // (#6360: a Nexus asset walk past its dedupe cap;
                        // #7622: Artifactory after a short page).
                        // It is one artifact, already done: take it back out
                        // of the totals instead of counting it as skipped.
                        *discovered -= 1;
                        *discovered_bytes -= size;
                        continue;
                    }
                    *skipped += 1;
                    continue;
                }

                // #4740: a `.deb`'s component comes from the source's
                // `deb.component` property when it has one; resolved once here
                // and threaded through, since the duplicate check below already
                // needs the destination path it decides.
                let debian_component = self
                    .debian_component(client.as_ref(), repo_key, package_type, &artifact_path)
                    .await;

                // Check for duplicates in the artifacts table (cross-job support)
                // This is checked BEFORE creating migration_item so we avoid tracking
                // duplicates that already exist, which makes delta migrations work
                let should_skip_duplicate = self
                    .check_artifact_duplicate(
                        keys.target.as_str(),
                        &artifact_path,
                        &source_path,
                        &ExpectedChecksums {
                            sha256: expected_sha256.clone(),
                            sha1: expected_sha1.clone(),
                        },
                        conflict_resolution,
                        package_type,
                        debian_component.as_deref(),
                    )
                    .await?;

                if should_skip_duplicate {
                    tracing::debug!(
                        repo = %repo_key,
                        path = %artifact_path,
                        "Skipping duplicate artifact (already exists with matching checksum)"
                    );
                    // #3927: repair a pre-fix import's missing Maven
                    // coordinates instead of skipping past them. A write, so
                    // not on a dry run.
                    if !self.config.dry_run {
                        self.repair_migrated_maven_metadata(
                            keys.target.as_str(),
                            package_type,
                            &artifact_path,
                        )
                        .await;
                        // #6519: a delta run picks up downloads made in the
                        // source since the last run.
                        self.import_source_timestamps(
                            keys.target.as_str(),
                            package_type,
                            &artifact_path,
                            debian_component.as_deref(),
                            artifact,
                        )
                        .await;
                    }
                    *skipped += 1;
                    continue;
                }

                // Dry run: report what would move and stop here, ahead of
                // every DB write, the download, and the storage put. It sits
                // after the read-only skip checks above so a dry run counts an
                // artifact the destination already holds as skipped, the way
                // the real run would, instead of as one it would transfer
                // (#6196).
                if self.config.dry_run {
                    *completed += 1;
                    *transferred += size;
                    continue;
                }

                // Add migration item to database (or get existing one on resume)
                let item_id = self
                    .add_migration_item(
                        job_id,
                        MigrationItemType::Artifact,
                        &source_path,
                        size,
                        item_checksum.as_deref(),
                    )
                    .await?;

                // Log debug info for Docker manifests (especially helpful if they fail due to repo not being offline)
                if is_docker_manifest_path(&artifact_path) {
                    tracing::debug!(
                        repo = %repo_key,
                        path = %artifact_path,
                        "Attempting download of Docker manifest (requires source repo to be offline)"
                    );
                }

                self.process_single_artifact(
                    item_id,
                    client.clone(),
                    repo_storage.clone(),
                    keys,
                    package_type,
                    &artifact_path,
                    &source_path,
                    size,
                    ExpectedChecksums {
                        sha256: expected_sha256,
                        sha1: expected_sha1,
                    },
                    conflict_resolution,
                    include_metadata,
                    completed,
                    failed,
                    skipped,
                    transferred,
                    debian_component.as_deref(),
                )
                .await?;
                self.import_source_timestamps(
                    keys.target.as_str(),
                    package_type,
                    &artifact_path,
                    debian_component.as_deref(),
                    artifact,
                )
                .await;

                // Update progress
                self.migration_service
                    .update_job_progress(
                        job_id,
                        *completed,
                        *failed,
                        *skipped,
                        *transferred,
                        SourceView::Partial,
                    )
                    .await?;

                self.send_progress_update(
                    &progress_tx,
                    job_id,
                    *completed,
                    *failed,
                    *skipped,
                    *transferred,
                    Some(source_path.clone()),
                )
                .await;

                self.apply_throttle().await;
            }

            // Publish the numerator now the page is fully accounted for.
            //
            // The only other per-artifact progress write sits at the end of the
            // transfer block, and the three arms that `continue` before it -- a
            // dry run, an item an earlier pass already completed, and a
            // duplicate already in the destination -- reach it for no artifact
            // at all. A job made of those published a denominator per page and
            // a numerator only once the run was over, so for its whole running
            // life it read `0/N` at 0% and then jumped straight to `N/N`
            // (#3510). Per page rather than per artifact keeps the write rate
            // of an all-skip delta run where it was.
            self.migration_service
                .update_job_progress(
                    job_id,
                    *completed,
                    *failed,
                    *skipped,
                    *transferred,
                    SourceView::Partial,
                )
                .await?;

            // Advance the cursor. AQL's `range.total` reports the count of
            // rows in the current page (matching `end_pos - start_pos`), so
            // termination must be decided from the page shape, not from a
            // running total. Only an empty page means the result set is
            // exhausted; see `should_fetch_next_page`.
            if !artifacts.incomplete && !should_fetch_next_page(page_len) {
                break;
            }

            // Guard against a pathological source that returns full pages
            // without advancing the cursor. This prevents an infinite loop
            // if the offset fails to move forward.
            let new_offset = offset.saturating_add(page_len as i64);
            if new_offset <= offset {
                tracing::warn!(
                    job_id = %job_id,
                    repo = %repo_key,
                    offset,
                    "AQL pagination cursor failed to advance; stopping to avoid infinite loop"
                );
                break;
            }
            offset = new_offset;
        }

        Ok(RepoProcessOutcome::Completed)
    }

    /// Check if a migration item was already completed (for resume support)
    async fn is_item_already_completed(
        &self,
        job_id: Uuid,
        source_path: &str,
    ) -> Result<bool, MigrationError> {
        let already_done: Option<(String,)> = sqlx::query_as(
            "SELECT status FROM migration_items WHERE job_id = $1 AND source_path = $2 AND status = 'completed'"
        )
        .bind(job_id)
        .bind(source_path)
        .fetch_optional(&self.db)
        .await?;
        Ok(already_done.is_some())
    }

    /// Process a single artifact: check duplicates, transfer, verify, and update status
    #[allow(clippy::too_many_arguments)]
    async fn process_single_artifact(
        &self,
        item_id: Uuid,
        client: Arc<dyn SourceRegistry>,
        repo_storage: Arc<dyn StorageBackend>,
        keys: &RepoKeys,
        package_type: &str,
        artifact_path: &str,
        source_path: &str,
        size: i64,
        expected: ExpectedChecksums,
        conflict_resolution: ConflictResolution,
        include_metadata: bool,
        completed: &mut i32,
        failed: &mut i32,
        skipped: &mut i32,
        transferred: &mut i64,
        debian_component: Option<&str>,
    ) -> Result<(), MigrationError> {
        // Read the source by source key; write the destination by target key.
        let repo_key = keys.source.as_str();
        let should_skip = self
            .check_artifact_duplicate(
                keys.target.as_str(),
                artifact_path,
                source_path,
                &expected,
                conflict_resolution,
                package_type,
                debian_component,
            )
            .await?;
        // #4657: a `.deb` imported before the importer registered Debian
        // packages is re-imported (in place) rather than skipped.
        let should_skip = should_skip
            && !self
                .debian_registration_missing(
                    keys.target.as_str(),
                    package_type,
                    artifact_path,
                    debian_component,
                )
                .await;

        if should_skip {
            // #3927: a repository migrated before the importer wrote Maven
            // coordinates has rows but no `maven-metadata.xml`; re-running the
            // job repairs it here instead of skipping past it.
            self.repair_migrated_maven_metadata(keys.target.as_str(), package_type, artifact_path)
                .await;
            self.migration_service
                .skip_item(item_id, "Artifact already exists")
                .await?;
            *skipped += 1;
            return Ok(());
        }

        match self
            .transfer_artifact(
                Some(item_id),
                client,
                repo_storage,
                keys,
                package_type,
                artifact_path,
                include_metadata,
                &expected,
                debian_component,
            )
            .await
        {
            Ok(transfer_result) => {
                self.finalize_transfer(
                    item_id,
                    &transfer_result,
                    &expected,
                    size,
                    completed,
                    failed,
                    transferred,
                )
                .await?;
            }
            Err(e) => {
                let err_msg = e.to_string();

                // Skip only when source reports not found right now.
                // This keeps items eligible for future migration runs when cache entries become available.
                if should_skip_failed_cache_artifact(
                    &err_msg,
                    package_type,
                    repo_key,
                    artifact_path,
                ) {
                    let skip_reason = build_cache_skip_reason(&err_msg);

                    tracing::info!(
                        item_id = %item_id,
                        repo = %repo_key,
                        path = %artifact_path,
                        "Cache metadata/index artifact currently unavailable from source; skipping for this run and eligible on future runs"
                    );

                    self.migration_service
                        .skip_item(item_id, &skip_reason)
                        .await?;
                    *skipped += 1;
                } else {
                    self.migration_service.fail_item(item_id, &err_msg).await?;
                    *failed += 1;
                }
            }
        }

        Ok(())
    }

    /// The `artifact_metadata` document the RPM upload paths record for a
    /// `.rpm`, read from the migrated file's header (#3925). `None` for other
    /// formats and files, for an unreadable header, and for a header over the
    /// repodata indexing limits (which a native upload would refuse; here the
    /// package is still migrated and listed from its filename).
    async fn migration_rpm_metadata(
        &self,
        package_type: &str,
        artifact_path: &str,
        temp_path: &std::path::Path,
    ) -> Option<serde_json::Value> {
        if !package_type.eq_ignore_ascii_case("rpm") || !artifact_path.ends_with(".rpm") {
            return None;
        }
        let filename = artifact_path.rsplit('/').next().unwrap_or(artifact_path);
        let prefix = crate::api::handlers::upload::read_rpm_header_prefix(temp_path)
            .await
            .ok()?;
        // Parsing an untrusted header (up to `RPM_HEADER_READ_MAX`) is CPU
        // work; keep it off the async runtime, as the upload paths do.
        let filename = filename.to_string();
        match tokio::task::spawn_blocking(move || {
            crate::api::handlers::rpm::build_rpm_artifact_metadata(&filename, &prefix)
        })
        .await
        {
            Ok(Ok(meta)) => meta,
            // Unlike an upload, which refuses an over-limit header with 400,
            // the migration still moves the bytes: the package is listed from
            // its filename, and the repodata heal marks it unparseable.
            Ok(Err(_)) => {
                tracing::warn!(
                    path = %artifact_path,
                    "RPM header exceeds the repodata indexing limits; migrated without header metadata"
                );
                None
            }
            Err(e) => {
                tracing::warn!(
                    path = %artifact_path,
                    error = %e,
                    "RPM header parse task failed; migrated without header metadata"
                );
                None
            }
        }
    }

    /// The component the source records for a Debian package (#4740), read
    /// from its `deb.component` property. `None` for other formats and files,
    /// a source without properties (Nexus), and a failed lookup: the path
    /// then decides (see [`debian_destination_path`]).
    async fn debian_component(
        &self,
        client: &dyn SourceRegistry,
        repo_key: &str,
        package_type: &str,
        artifact_path: &str,
    ) -> Option<String> {
        if !package_type.eq_ignore_ascii_case("debian")
            || !is_debian_package_file(extract_name_from_path(artifact_path))
        {
            return None;
        }
        match client.get_properties(repo_key, artifact_path).await {
            Ok(props) => props
                .properties
                .as_ref()
                .and_then(debian_component_from_properties),
            Err(e) => {
                tracing::debug!(
                    repo = %repo_key,
                    path = %artifact_path,
                    error = %e,
                    "could not read deb.component; the path decides the component"
                );
                None
            }
        }
    }

    /// The parsed control file of a migrated `.deb`, validated exactly as the
    /// native `PUT /debian/<repo>/pool/...` and the chunked completion (#1846)
    /// validate it, against the pool path the row is stored under (#4657).
    /// `None` for other formats and files, and for a package whose control
    /// file is unreadable or disagrees with its file name: a native upload
    /// refuses those with 400; here the bytes still move and the package is
    /// listed from its file name, as before.
    async fn migration_debian_package(
        &self,
        package_type: &str,
        artifact_path: &str,
        temp_path: &std::path::Path,
        debian_component: Option<&str>,
    ) -> Option<crate::api::handlers::debian::StagedDebianPackage> {
        if !package_type.eq_ignore_ascii_case("debian") {
            return None;
        }
        let stored_path = debian_destination_path(artifact_path, debian_component);
        match crate::api::handlers::debian::finalize_from_staged(&stored_path, temp_path).await {
            Ok(package) => package,
            Err(reason) => {
                tracing::warn!(
                    path = %artifact_path,
                    reason = %reason,
                    "Debian control file unreadable or inconsistent; migrated without package registration"
                );
                None
            }
        }
    }

    /// Whether a Debian package already imported under its pool path still
    /// lacks the control document the native upload records (#4657). A
    /// repository migrated before the fix has the rows but none of that, so
    /// a re-run must re-import such an item instead of skipping it as a
    /// duplicate; the re-import refreshes the row in place. `false` for every
    /// other format and file, and on a lookup error (the skip stands).
    async fn debian_registration_missing(
        &self,
        target_key: &str,
        package_type: &str,
        artifact_path: &str,
        debian_component: Option<&str>,
    ) -> bool {
        if !package_type.eq_ignore_ascii_case("debian")
            || crate::services::artifact_metadata::parse_name_and_version(
                "debian",
                extract_name_from_path(artifact_path),
                artifact_path,
            )
            .version
            .is_none()
        {
            return false;
        }
        let registered = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS ( \
                 SELECT 1 FROM artifacts a \
                 JOIN repositories r ON r.id = a.repository_id \
                 JOIN artifact_metadata am ON am.artifact_id = a.id \
                 WHERE r.key = $1 AND a.path = $2 AND a.is_deleted = false \
                   AND am.format = 'debian')",
        )
        .bind(target_key)
        .bind(debian_destination_path(artifact_path, debian_component))
        .fetch_one(&self.db)
        .await;
        match registered {
            Ok(registered) => !registered,
            Err(e) => {
                tracing::warn!(
                    repo = %target_key,
                    path = %artifact_path,
                    error = %e,
                    "could not check the Debian registration of an already-migrated package"
                );
                false
            }
        }
    }

    /// With `import_source_timestamps`, move a migrated artifact's
    /// `created_at` back to the source's creation date and keep one
    /// `download_statistics` marker row at the source's last download (#6519).
    /// Both only move one way (earlier, later), are clamped to now and ignored
    /// before 2000-01-01, so a re-run never adds a second marker row, a skewed
    /// source clock never dates anything in the future and a zero date never
    /// makes the row look old. Only rows the migration wrote
    /// (`origin.kind = 'migration'`) are touched, and the search document is
    /// rewritten only when a value changed. OCI is out of scope, and so is a
    /// conda target: its `indexed_timestamp` falls back to `created_at` (CEP 47), so
    /// moving that after the row was listed would change a value clients have
    /// already seen.
    async fn import_source_timestamps(
        &self,
        target_key: &str,
        package_type: &str,
        artifact_path: &str,
        debian_component: Option<&str>,
        source: &crate::services::artifactory_client::AqlResult,
    ) {
        if !self.config.import_source_timestamps || is_oci_package_type(package_type) {
            return;
        }
        let parse = |raw: &Option<String>| {
            raw.as_deref()
                .and_then(|r| chrono::DateTime::parse_from_rfc3339(r).ok())
                .map(|at| at.with_timezone(&chrono::Utc))
                .filter(|at| at.timestamp() >= SOURCE_TIMESTAMP_FLOOR)
        };
        let created = parse(&source.created);
        let last_downloaded = parse(&source.last_downloaded);
        if created.is_none() && last_downloaded.is_none() {
            return;
        }
        let stored_path = duplicate_lookup_path(package_type, artifact_path, debian_component);
        let result = sqlx::query_scalar::<_, Uuid>(
            "WITH target AS ( \
                 SELECT a.id, a.repository_id FROM artifacts a \
                 JOIN repositories r ON r.id = a.repository_id \
                 WHERE r.key = $1 AND a.path = $2 AND a.is_deleted = false \
                   AND a.origin->>'kind' = 'migration' \
                   AND r.format::text NOT IN ('conda', 'conda_native') \
             ), dated AS ( \
                 UPDATE artifacts a SET created_at = LEAST($3, NOW()) \
                 FROM target t WHERE a.id = t.id AND $3::TIMESTAMPTZ IS NOT NULL \
                   AND LEAST($3, NOW()) < a.created_at \
                 RETURNING a.id \
             ), moved AS ( \
                 UPDATE download_statistics ds SET downloaded_at = $4 \
                 FROM target t \
                 WHERE ds.artifact_id = t.id AND ds.user_agent = $5 \
                   AND $4::TIMESTAMPTZ IS NOT NULL AND $4 <= NOW() \
                   AND $4 > ds.downloaded_at \
                 RETURNING ds.artifact_id \
             ), marked AS ( \
                 INSERT INTO download_statistics (artifact_id, user_agent, downloaded_at) \
                 SELECT t.id, $5, LEAST($4, NOW()) FROM target t \
                 WHERE $4::TIMESTAMPTZ IS NOT NULL AND NOT EXISTS ( \
                     SELECT 1 FROM download_statistics ds \
                     WHERE ds.artifact_id = t.id AND ds.user_agent = $5) \
                 RETURNING artifact_id \
             ) \
             SELECT repository_id FROM target \
             WHERE EXISTS (SELECT 1 FROM dated) OR EXISTS (SELECT 1 FROM moved) \
                OR EXISTS (SELECT 1 FROM marked)",
        )
        .bind(target_key)
        .bind(&stored_path)
        .bind(created)
        .bind(last_downloaded)
        .bind(SOURCE_LAST_DOWNLOADED_AGENT)
        .fetch_optional(&self.db)
        .await;
        match result {
            Ok(Some(repository_id)) => {
                self.index_migrated_artifact(repository_id, &stored_path)
                    .await
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(
                repo = %target_key,
                path = %artifact_path,
                error = %e,
                "could not import the source timestamps of a migrated artifact"
            ),
        }
    }

    /// Give an already-imported Maven file the `artifact_metadata` row that
    /// `maven-metadata.xml` generation reads, when it has none (#3927).
    ///
    /// Only fills a gap: an existing row (a live deploy's POM-derived one, or
    /// one this importer already wrote) is left untouched. Best-effort, like
    /// the catalog and search side effects: a failure here is logged and never
    /// fails or re-transfers an item whose content is already in place.
    async fn repair_migrated_maven_metadata(
        &self,
        target_key: &str,
        package_type: &str,
        artifact_path: &str,
    ) {
        let Some(meta) = migration_maven_metadata(package_type, artifact_path) else {
            return;
        };
        let stored_path = migration_destination_path(package_type, artifact_path);
        let result = sqlx::query_scalar::<_, Uuid>(
            "WITH target AS ( \
                 SELECT a.id, a.repository_id \
                 FROM artifacts a \
                 JOIN repositories r ON r.id = a.repository_id \
                 WHERE r.key = $1 AND a.path = $2 AND a.is_deleted = false \
             ), inserted AS ( \
                 INSERT INTO artifact_metadata (artifact_id, format, metadata) \
                 SELECT id, 'maven', $3 FROM target \
                 ON CONFLICT (artifact_id) DO NOTHING \
                 RETURNING artifact_id \
             ) \
             SELECT t.repository_id FROM target t \
             JOIN inserted i ON i.artifact_id = t.id",
        )
        .bind(target_key)
        .bind(&stored_path)
        .bind(&meta)
        .fetch_optional(&self.db)
        .await;
        match result {
            Ok(Some(repository_id)) => {
                if let (Some(group_id), Some(maven_artifact_id)) = (
                    meta.get("groupId").and_then(|v| v.as_str()),
                    meta.get("artifactId").and_then(|v| v.as_str()),
                ) {
                    crate::api::handlers::maven::invalidate_maven_metadata_cache(
                        repository_id,
                        group_id,
                        maven_artifact_id,
                    )
                    .await;
                }
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(
                repo = %target_key,
                path = %artifact_path,
                error = %e,
                "could not backfill Maven coordinates for an already-migrated artifact"
            ),
        }
    }

    /// Verify checksum and record transfer result as completed or failed
    #[allow(clippy::too_many_arguments)]
    async fn finalize_transfer(
        &self,
        item_id: Uuid,
        transfer_result: &TransferResult,
        expected: &ExpectedChecksums,
        size: i64,
        completed: &mut i32,
        failed: &mut i32,
        transferred: &mut i64,
    ) -> Result<(), MigrationError> {
        if let Some(mismatch) = self.verify_transfer_checksums(expected, transfer_result) {
            self.migration_service.fail_item(item_id, &mismatch).await?;
            *failed += 1;
            return Ok(());
        }

        self.migration_service
            .complete_item(
                item_id,
                &transfer_result.target_path,
                transfer_result.calculated_checksum.as_deref().unwrap_or(""),
            )
            .await?;
        *completed += 1;
        *transferred += size;
        Ok(())
    }

    /// Verify a transfer's checksums against the expected values.
    ///
    /// Compares each advertised digest (sha256 and sha1) against the
    /// locally computed digest of the same algorithm. A previous version
    /// of this check compared the single "best" expected digest against a
    /// locally computed sha256, which produced a guaranteed false positive
    /// whenever the source only advertised sha1 (issue #856).
    ///
    /// Returns `None` when verification passes or is not applicable, and
    /// `Some(error_message)` when a mismatch is detected.
    fn verify_transfer_checksums(
        &self,
        expected: &ExpectedChecksums,
        actual: &TransferResult,
    ) -> Option<String> {
        verify_expected_checksums(
            self.config.verify_checksums,
            expected,
            actual.calculated_sha256.as_deref(),
            actual.calculated_sha1.as_deref(),
        )
    }

    /// Send a progress update through the channel, if one is configured
    #[allow(clippy::too_many_arguments)]
    async fn send_progress_update(
        &self,
        progress_tx: &Option<mpsc::Sender<ProgressUpdate>>,
        job_id: Uuid,
        completed: i32,
        failed: i32,
        skipped: i32,
        transferred_bytes: i64,
        current_item: Option<String>,
    ) {
        if let Some(ref tx) = progress_tx {
            let _ = tx
                .send(ProgressUpdate {
                    job_id,
                    completed,
                    failed,
                    skipped,
                    transferred_bytes,
                    current_item,
                    status: MigrationJobStatus::Running,
                })
                .await;
        }
    }

    /// Apply throttle delay between artifact transfers if configured
    async fn apply_throttle(&self) {
        if self.config.throttle_delay_ms > 0 {
            tokio::time::sleep(tokio::time::Duration::from_millis(
                self.config.throttle_delay_ms,
            ))
            .await;
        }
    }

    /// Add a migration item to the database
    async fn add_migration_item(
        &self,
        job_id: Uuid,
        item_type: MigrationItemType,
        source_path: &str,
        size_bytes: i64,
        checksum: Option<&str>,
    ) -> Result<Uuid, MigrationError> {
        let item_id: (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO migration_items (job_id, item_type, source_path, size_bytes, checksum_source)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (job_id, source_path) DO UPDATE SET size_bytes = EXCLUDED.size_bytes
            RETURNING id
            "#,
        )
        .bind(job_id)
        .bind(item_type.to_string())
        .bind(source_path)
        .bind(size_bytes)
        .bind(checksum)
        .fetch_one(&self.db)
        .await?;

        Ok(item_id.0)
    }

    /// Check if an artifact already exists with the same checksum.
    ///
    /// #2596: for Docker/OCI manifest items a checksum match on the manifest
    /// `artifacts` row alone is NOT sufficient to skip. A hollow repository
    /// (manifests/tags imported but referenced blobs or child manifests never
    /// transferred, e.g. a pre-#2582 partial migration) has every manifest row
    /// present with a matching checksum, so a plain checksum skip turns the
    /// documented remedy — "re-run the migration" — into a silent no-op: the
    /// item never reaches `process_single_artifact`, the referenced-content
    /// walker never runs, and the job reports a clean success while every
    /// layer still 404s. A manifest therefore only counts as a duplicate when
    /// its referenced content is complete; otherwise it falls through so the
    /// walker can fetch the missing pieces (registered content is deduped, so
    /// genuinely-complete items stay idempotent).
    #[allow(clippy::too_many_arguments)]
    async fn check_artifact_duplicate(
        &self,
        repo_key: &str,
        artifact_path: &str,
        legacy_source_path: &str,
        expected: &ExpectedChecksums,
        conflict_resolution: ConflictResolution,
        package_type: &str,
        debian_component: Option<&str>,
    ) -> Result<bool, MigrationError> {
        // Docker/OCI blobs no longer produce an `artifacts` row (they live
        // only in `oci_blobs`, matching the live push path), so their
        // duplicate check is against `oci_blobs` keyed by digest rather than
        // the `artifacts` checksum the manifest path uses. Blobs are
        // untouched by the #2596 completeness gate — a matching digest still
        // skips under `Skip`, and `Overwrite`/`Rename` still re-process.
        if is_oci_package_type(package_type) {
            if let OciRole::Blob { digest } = classify_oci_source_artifact(artifact_path) {
                let existing: Option<String> = sqlx::query_scalar(
                    "SELECT b.digest FROM oci_blobs b \
                     JOIN repositories r ON r.id = b.repository_id \
                     WHERE r.key = $1 AND b.digest = $2",
                )
                .bind(repo_key)
                .bind(&digest)
                .fetch_optional(&self.db)
                .await?;
                return Ok(existing.is_some()
                    && decide_duplicate_match(
                        expected,
                        digest.strip_prefix("sha256:").unwrap_or(&digest),
                        None,
                        conflict_resolution,
                    ));
            }
        }

        // Match artifacts in the same repository by repository-relative path,
        // with a fallback for legacy rows where the path was saved
        // repo-prefixed. Docker/OCI manifests are the exception (#3533 F1): a
        // manifest counts as already imported ONLY under the canonical
        // `v2/<image>/manifests/<reference>` path the live push path writes.
        // A row under the pre-#3533 legacy shape is precisely what a re-run
        // must replace, so matching it here would turn the documented remedy
        // ("re-run the migration") into a silent no-op — the same trap #2596
        // closed for hollow manifests.
        let oci_canonical_path = if is_oci_package_type(package_type) {
            match classify_oci_source_artifact(artifact_path) {
                OciRole::Manifest { image, reference } => {
                    Some(format!("v2/{}/manifests/{}", image, reference))
                }
                _ => None,
            }
        } else {
            None
        };
        let existing: Option<(String, Option<String>)> = match &oci_canonical_path {
            Some(canonical) => {
                sqlx::query_as(
                    r#"
                    SELECT a.checksum_sha256, a.checksum_sha1
                    FROM artifacts a
                    JOIN repositories r ON r.id = a.repository_id
                    WHERE r.key = $1 AND a.is_deleted = false AND a.path = $2
                    LIMIT 1
                    "#,
                )
                .bind(repo_key)
                .bind(canonical)
                .fetch_optional(&self.db)
                .await?
            }
            None => {
                // #3654: the legacy arm is consulted only for a format whose
                // destination path DIFFERS from the source-relative path, i.e.
                // one whose rows the version-less fallback never wrote. Where
                // the two are the same string — `generic`/`raw` and every
                // other format that falls through `parse_name_and_version`
                // without a version, plus the Maven family — a surviving
                // `<repo_key>/<path>` row is precisely what a re-run must
                // repair, so counting it as a duplicate of the canonical
                // `<path>` row would turn the documented remedy into a silent
                // no-op. Same rule #3533 applied to Docker/OCI manifests,
                // reached here through the shared path helper rather than a
                // second copy of the shape.
                let lookup_path =
                    duplicate_lookup_path(package_type, artifact_path, debian_component);
                let legacy_candidate: Option<&str> = if lookup_path == artifact_path {
                    None
                } else {
                    Some(legacy_source_path)
                };
                sqlx::query_as(
                    r#"
                    SELECT a.checksum_sha256, a.checksum_sha1
                    FROM artifacts a
                    JOIN repositories r ON r.id = a.repository_id
                    WHERE r.key = $1
                      AND a.is_deleted = false
                      AND (a.path = $2 OR a.path = $3)
                    ORDER BY CASE WHEN a.path = $2 THEN 0 ELSE 1 END
                    LIMIT 1
                    "#,
                )
                .bind(repo_key)
                .bind(&lookup_path)
                .bind(legacy_candidate)
                .fetch_optional(&self.db)
                .await?
            }
        };

        let Some((existing_sha256, existing_sha1)) = existing else {
            return Ok(false); // No duplicate
        };

        if !decide_duplicate_match(
            expected,
            &existing_sha256,
            existing_sha1.as_deref(),
            conflict_resolution,
        ) {
            return Ok(false);
        }

        // #2596: the checksum matched, but for a Docker/OCI manifest that only
        // proves the manifest BYTES were transferred — not that its referenced
        // config/layer blobs and child manifests exist. Re-process hollow
        // manifests so the referenced-content walk can complete them.
        if is_oci_package_type(package_type)
            && matches!(
                classify_oci_source_artifact(artifact_path),
                OciRole::Manifest { .. }
            )
        {
            // `artifacts.checksum_sha256` is the digest of the stored manifest
            // bytes, so `'sha256:' || checksum_sha256` is exactly the digest
            // the OCI index tables key on (see oci_migration_reindex).
            let manifest_digest = format!("sha256:{existing_sha256}");
            if !self
                .oci_manifest_content_complete(repo_key, &manifest_digest)
                .await?
            {
                tracing::info!(
                    repo = %repo_key,
                    path = %artifact_path,
                    digest = %manifest_digest,
                    "Manifest already exists with matching checksum but its referenced \
                     OCI content is incomplete; re-processing to repair the hollow image"
                );
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// #3533 F2: refuse to let a second, different manifest from the SAME job
    /// silently replace one already imported under the shared canonical
    /// `v2/<image>/manifests/<reference>` path.
    ///
    /// Artifactory can export both `<image>/<tag>/manifest.json` and
    /// `<image>/<tag>/list.manifest.json`, and a Nexus listing can carry
    /// `v2/<image>/...` next to `v2/-/<image>/...`; each pair classifies to
    /// one `(image, reference)`. `artifacts` has exactly one unique key,
    /// `(repository_id, path)`, and the shared upsert is `DO UPDATE`, so the
    /// later arrival would overwrite the earlier one's digest and re-point the
    /// tag to whichever manifest the source happened to list last.
    ///
    /// Only a *different* digest at an already-written canonical path is a
    /// candidate; identical bytes are a dedup. Whether the earlier row came
    /// from this job is decided from `migration_items`: a completed sibling
    /// whose source path classifies to the same identity with a different
    /// `checksum_target` means the export is ambiguous, and the item fails
    /// naming both paths and digests. Without such a sibling the existing row
    /// predates this job (a tag that moved upstream since the last run, or a
    /// native push) and the overwrite is the re-migration the operator asked
    /// for.
    #[allow(clippy::too_many_arguments)]
    async fn reject_conflicting_manifest_identity(
        &self,
        item_id: Option<Uuid>,
        repository_id: Uuid,
        keys: &RepoKeys,
        artifact_path: &str,
        image: &str,
        reference: &str,
        canonical_path: &str,
        sha256_hex: &str,
    ) -> Result<(), MigrationError> {
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT checksum_sha256 FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(repository_id)
        .bind(canonical_path)
        .fetch_optional(&self.db)
        .await?;
        let Some(existing_hex) = existing else {
            return Ok(());
        };
        if existing_hex == sha256_hex {
            return Ok(());
        }
        let Some(item_id) = item_id else {
            return Ok(());
        };

        let siblings: Vec<(String, Option<String>)> = sqlx::query_as(
            r#"
            SELECT source_path, checksum_target
            FROM migration_items
            WHERE job_id = (SELECT job_id FROM migration_items WHERE id = $1)
              AND id <> $1
              AND item_type = 'artifact'
              AND status = 'completed'
              AND (source_path LIKE '%/manifest.json'
                   OR source_path LIKE '%/list.manifest.json'
                   OR source_path LIKE '%/manifests/%')
            "#,
        )
        .bind(item_id)
        .fetch_all(&self.db)
        .await?;

        let source_prefix = format!("{}/", keys.source);
        for (sibling_source_path, sibling_hex) in siblings {
            let sibling_relative = sibling_source_path
                .strip_prefix(&source_prefix)
                .unwrap_or(&sibling_source_path);
            let same_identity = matches!(
                classify_oci_source_artifact(sibling_relative),
                OciRole::Manifest { image: ref i, reference: ref r } if i == image && r == reference
            );
            if !same_identity {
                continue;
            }
            match sibling_hex.as_deref() {
                Some(hex) if hex == sha256_hex => continue,
                _ => {}
            }
            return Err(MigrationError::Other(format!(
                "Docker/OCI source lists two different manifests for '{image}:{reference}': \
                 '{sibling_source_path}' (sha256:{}) was already imported and \
                 '{artifact_path}' (sha256:{sha256_hex}) would silently replace it under the \
                 same canonical path '{canonical_path}'. Resolve the ambiguous export before \
                 re-running the migration",
                sibling_hex.as_deref().unwrap_or("unknown")
            )));
        }

        tracing::info!(
            repository_id = %repository_id,
            path = %canonical_path,
            previous = %existing_hex,
            new = %sha256_hex,
            "replacing an existing manifest row with the source's current digest"
        );
        Ok(())
    }

    /// Decide whether a migrated Docker/OCI manifest's referenced content is
    /// fully present in this repository's OCI index (#2596).
    ///
    /// Complete means, over the manifest and (for an index) every descendant
    /// manifest reachable through `oci_manifest_refs`:
    /// - the manifest itself is registered (an `oci_tags` row carries its
    ///   digest — the live push path and the migration both record child
    ///   manifests this way),
    /// - every referenced blob edge in `manifest_blob_refs` resolves to an
    ///   `oci_blobs` row, and
    /// - every index→child edge resolves to a registered child manifest.
    ///
    /// This mirrors the hollow-tag detection in
    /// `oci_migration_reindex::reconcile_hollow_and_orphan_tags`, extended
    /// recursively so a registered-but-hollow child also marks its parent
    /// index incomplete. An unregistered manifest (no `oci_tags` row at all —
    /// e.g. a pre-1.5.8 import where the startup reindex has not run) is
    /// incomplete by definition: re-processing registers it and fetches its
    /// content.
    async fn oci_manifest_content_complete(
        &self,
        repo_key: &str,
        manifest_digest: &str,
    ) -> Result<bool, MigrationError> {
        let (complete,): (bool,) = sqlx::query_as(
            r#"
            WITH RECURSIVE repo AS (
                SELECT id FROM repositories WHERE key = $1
            ),
            closure AS (
                SELECT $2::text AS digest
                UNION
                SELECT mr.child_digest
                FROM oci_manifest_refs mr
                JOIN closure c ON mr.parent_digest = c.digest
                WHERE mr.repository_id IN (SELECT id FROM repo)
            )
            SELECT
                EXISTS (
                    SELECT 1 FROM oci_tags ot
                    WHERE ot.repository_id IN (SELECT id FROM repo)
                      AND ot.manifest_digest = $2
                )
                AND NOT EXISTS (
                    SELECT 1 FROM manifest_blob_refs br
                    WHERE br.repository_id IN (SELECT id FROM repo)
                      AND br.manifest_digest IN (SELECT digest FROM closure)
                      AND NOT EXISTS (
                            SELECT 1 FROM oci_blobs ob
                            WHERE ob.repository_id = br.repository_id
                              AND ob.digest = br.blob_digest
                      )
                )
                AND NOT EXISTS (
                    SELECT 1 FROM oci_manifest_refs mr
                    WHERE mr.repository_id IN (SELECT id FROM repo)
                      AND mr.parent_digest IN (SELECT digest FROM closure)
                      AND NOT EXISTS (
                            SELECT 1 FROM oci_tags ct
                            WHERE ct.repository_id = mr.repository_id
                              AND ct.manifest_digest = mr.child_digest
                      )
                )
            "#,
        )
        .bind(repo_key)
        .bind(manifest_digest)
        .fetch_one(&self.db)
        .await?;
        Ok(complete)
    }

    /// Transfer an artifact from Artifactory to Artifact Keeper.
    ///
    /// Streams the source response straight to a temp file on disk. Each
    /// chunk is hashed (sha256 + sha1) and discarded as soon as it lands on
    /// disk, so peak memory usage is O(chunk_size) instead of
    /// O(artifact_size). Without this, a 10 GB Maven artifact would buffer
    /// the entire body into a `Bytes` before storage write and OOM the AK
    /// host (issue #1422).
    ///
    /// The temp file is then handed to `StorageBackend::put_stream` (not
    /// `put_file`) using a `ReaderStream`, so the upload path is also
    /// memory-bounded. The previous default `put_file` impl called
    /// `tokio::fs::read(path)` which reintroduced the full-body buffer at
    /// the storage layer (#1512 review): cloud backends inherited it, so
    /// streaming to a temp file but then loading 10 GB into RAM still OOM'd
    /// the host. Routing through `put_stream` engages each backend's real
    /// streaming primitive (S3 multipart, GCS resumable, filesystem
    /// temp-and-rename, Azure single-PUT with `wrap_stream`).
    ///
    /// Checksum verification (when an expected sha256/sha1 was advertised
    /// by the source) runs BEFORE the storage put, not after. A truncated
    /// or corrupted body is detected on the temp file and returns
    /// `MigrationError::ChecksumMismatch` without ever writing to permanent
    /// storage or inserting an `artifacts` row. Previously, mismatch
    /// detection happened in `finalize_transfer` AFTER the bytes were
    /// committed, leaving corrupt blobs in storage on failure (#1512
    /// review).
    #[allow(clippy::too_many_arguments)]
    ///
    /// `item_id` is the `migration_items` row being transferred, when there is
    /// one; it scopes the #3533 F2 check to sibling items of the same job.
    #[allow(clippy::too_many_arguments)]
    async fn transfer_artifact(
        &self,
        item_id: Option<Uuid>,
        client: Arc<dyn SourceRegistry>,
        repo_storage: Arc<dyn StorageBackend>,
        keys: &RepoKeys,
        package_type: &str,
        artifact_path: &str,
        include_metadata: bool,
        expected: &ExpectedChecksums,
        debian_component: Option<&str>,
    ) -> Result<TransferResult, MigrationError> {
        use futures::StreamExt;
        use tokio::io::AsyncWriteExt;

        // Read from the source by source key (download, properties, and the OCI
        // referenced-content walk, which also fetches from source). Destination
        // writes below (repo-id lookup, stored path) use keys.target.
        let repo_key = keys.source.as_str();

        // Open the source as a chunked stream rather than `download_artifact`,
        // which buffers the whole body in memory (#1422).
        let mut stream = client
            .download_artifact_stream(repo_key, artifact_path)
            .await?;

        // Spill chunks to a NamedTempFile while computing checksums
        // incrementally. `NamedTempFile` is created via the blocking
        // tempfile crate, but reopened as a `tokio::fs::File` so writes go
        // through the async executor without per-chunk blocking-thread
        // hops. Each chunk is hashed (sha256 + sha1) and dropped as soon
        // as it lands on disk so peak memory is O(chunk_size).
        //
        // The spill base is the configured staging dir (STORAGE_PATH-backed),
        // NOT the default `NamedTempFile::new()` location (`$TMPDIR`/`/tmp`).
        // On Kubernetes `/tmp` is the pod's ephemeral overlay and a multi-GiB
        // Maven JAR would fill it and trigger eviction (issue #1608, same
        // class as the incus upload fix #1622).
        let staging_dir = resolve_migration_staging_dir(&self.config.staging_path).await?;
        let temp = tempfile::NamedTempFile::new_in(&staging_dir).map_err(|e| {
            MigrationError::StorageError(format!(
                "Failed to create temp file in {}: {e}",
                staging_dir.display()
            ))
        })?;
        let temp_path = temp.path().to_path_buf();
        let mut writer = tokio::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&temp_path)
            .await
            .map_err(|e| {
                MigrationError::StorageError(format!("Failed to open temp file for write: {e}"))
            })?;

        let mut sha256_hasher = Sha256::new();
        let mut sha1_hasher = Sha1::new();
        let mut content_size: usize = 0;

        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(MigrationError::from)?;
            sha256_hasher.update(&chunk);
            sha1_hasher.update(&chunk);
            content_size += chunk.len();
            writer.write_all(&chunk).await.map_err(|e| {
                MigrationError::StorageError(format!("Failed to write chunk to temp: {e}"))
            })?;
            // Explicit drop so the chunk's heap allocation is released
            // before we await the next read. Belt-and-suspenders: the
            // borrow checker would drop it at end of scope anyway.
            drop(chunk);
        }

        // Drop the stream so the underlying connection can be reused.
        drop(stream);

        // Flush and sync so the file's contents are fully on disk before
        // storage reads back from `temp_path` and before we hand off to
        // metadata extraction. Without this, a fast `put_file` rename can
        // race the kernel's writeback and surface a short read.
        writer
            .flush()
            .await
            .map_err(|e| MigrationError::StorageError(format!("Failed to flush temp file: {e}")))?;
        writer
            .sync_all()
            .await
            .map_err(|e| MigrationError::StorageError(format!("Failed to sync temp file: {e}")))?;
        drop(writer);

        let sha256_hex = hex::encode(sha256_hasher.finalize());
        let sha1_hex = hex::encode(sha1_hasher.finalize());

        // Verify advertised checksums against locally computed digests
        // BEFORE committing the temp file to storage. This is the
        // "fail-fast on corruption" guarantee added in #1512 review: prior
        // versions of this code ran verification in `finalize_transfer`,
        // AFTER `put_file` had already written the (potentially corrupt)
        // bytes to storage and inserted an `artifacts` row. The
        // `NamedTempFile` is dropped on the early return, so the
        // truncated/tampered body never reaches permanent storage and no
        // database rows are inserted.
        if let Some(mismatch) = verify_expected_checksums(
            self.config.verify_checksums,
            expected,
            Some(&sha256_hex),
            Some(&sha1_hex),
        ) {
            return Err(MigrationError::ChecksumMismatch {
                path: artifact_path.to_string(),
                expected: format!(
                    "sha256={} sha1={}",
                    expected.sha256.as_deref().unwrap_or("none"),
                    expected.sha1.as_deref().unwrap_or("none"),
                ),
                actual: mismatch,
            });
        }

        // #2457: Docker/OCI destinations need format-aware registration.
        // The generic path below stores bytes under a CAS key and inserts an
        // `artifacts` row, but V2 pulls resolve ONLY through `oci_tags` +
        // `oci-manifests/<digest>` / `oci_blobs`, so a migrated image was
        // unpullable (MANIFEST_UNKNOWN) even though the job reported success.
        // Derive the artifact's role from the source path layout; anything
        // unrecognized (and every non-docker format) keeps the generic path
        // byte-for-byte.
        let oci_role = if is_oci_package_type(package_type) {
            classify_oci_source_artifact(artifact_path)
        } else {
            OciRole::NotOci
        };
        let computed_digest = format!("sha256:{sha256_hex}");

        // Content-addressed identity guard: when the source path itself names
        // a digest (blob files, content-addressed child-manifest folders), the
        // downloaded bytes MUST hash to it. Registering under the path digest
        // would serve corrupt bytes; registering under the computed digest
        // would leave the referenced digest dangling. Fail the item instead.
        let path_digest = match &oci_role {
            OciRole::Blob { digest } => Some(digest.as_str()),
            OciRole::Manifest { reference, .. } if reference.starts_with("sha256:") => {
                Some(reference.as_str())
            }
            _ => None,
        };
        if let Some(path_digest) = path_digest {
            if path_digest != computed_digest {
                return Err(MigrationError::ChecksumMismatch {
                    path: artifact_path.to_string(),
                    expected: path_digest.to_string(),
                    actual: computed_digest,
                });
            }
        }

        // Manifests must be buffered (they are handed to the OCI tag/ref
        // registration as JSON) — but only manifests. Layer blobs stay on the
        // streamed path below, preserving the O(chunk) memory guarantee
        // (#1422/#1512). A "manifest" beyond the index-manifest cap is not a
        // real manifest; fail the item rather than buffer it.
        let oci_manifest_body: Option<bytes::Bytes> = if matches!(
            oci_role,
            OciRole::Manifest { .. }
        ) {
            if content_size > crate::services::oci_manifest_refs_backfill::MAX_INDEX_MANIFEST_BYTES
            {
                return Err(MigrationError::Other(format!(
                    "Docker/OCI manifest '{artifact_path}' exceeds the {} byte manifest cap (got {content_size} bytes)",
                    crate::services::oci_manifest_refs_backfill::MAX_INDEX_MANIFEST_BYTES
                )));
            }
            let body = tokio::fs::read(&temp_path).await.map_err(|e| {
                MigrationError::StorageError(format!(
                    "Failed to read manifest temp file for OCI registration: {e}"
                ))
            })?;
            Some(bytes::Bytes::from(body))
        } else {
            None
        };

        // Classify manifest bodies by CONTENT, mirroring the live push path
        // (`handle_put_manifest`). A body that is neither an image nor an
        // index must surface as a per-item failure — silently importing it
        // would reproduce the unpullable-tag bug this fixes.
        let oci_manifest_class = match &oci_manifest_body {
            Some(body) => {
                let class = crate::api::handlers::oci_v2::classify_manifest(body);
                if matches!(
                    class,
                    crate::api::handlers::oci_v2::ManifestClass::Malformed
                ) {
                    return Err(MigrationError::Other(format!(
                        "Docker/OCI manifest '{artifact_path}' is neither an image manifest nor an image index (or is not valid JSON)"
                    )));
                }
                Some(class)
            }
            None => None,
        };

        // Extract format-specific package metadata (npm package.json, helm
        // Chart.yaml, etc.) from the on-disk temp file BEFORE storage takes
        // ownership of it. Reading from disk (vs. an in-memory buffer)
        // keeps the streaming-memory guarantee for non-npm/helm formats
        // and is bounded for npm/helm because those tarballs are small.
        // Returns None for unknown formats; the artifact INSERT proceeds
        // either way and only the metadata row is skipped.
        // #4657: a `.deb` is registered the way the native upload registers
        // it: its control document (what `Packages`/`Release` render) is
        // written with the row below, and the catalog row and maintainer-
        // script analysis follow the commit.
        let debian_package = self
            .migration_debian_package(package_type, artifact_path, &temp_path, debian_component)
            .await;

        // #2561: permit-scoped decode; on saturation skip the best-effort
        // extraction (only the metadata row is skipped).
        let extracted_metadata = crate::util::bounded_archive::with_ingest_extraction(|| {
            crate::services::artifact_metadata::extract_artifact_metadata_from_path(
                package_type,
                &temp_path,
            )
        })
        .ok()
        .flatten()
        // #3927: Maven coordinates carry no archive metadata to extract, but
        // `maven-metadata.xml` is generated from `artifact_metadata` rows
        // (`format = 'maven'`, `groupId`/`artifactId`). Without one a migrated
        // coordinate resolved by exact version yet had no metadata document,
        // so LATEST/RELEASE resolution fell through to another repository.
        .or_else(|| migration_maven_metadata(package_type, artifact_path))
        .or_else(|| {
            debian_package
                .as_ref()
                .map(|package| package.control_document().clone())
        });

        // #3925: an RPM's header metadata (summary, requires/provides, the
        // #3801 repodata block) is what repodata renders beyond the filename.
        // Read the same bounded header prefix the generic upload path reads,
        // from the spilled temp file, and record it after the row commits.
        let rpm_metadata = self
            .migration_rpm_metadata(package_type, artifact_path, &temp_path)
            .await;

        // Get metadata if requested
        let metadata = if include_metadata {
            match client.get_properties(repo_key, artifact_path).await {
                Ok(props) => props.properties,
                Err(_) => None,
            }
        } else {
            None
        };

        // Upload to Artifact Keeper storage. Docker/OCI manifests and blobs
        // go to the digest-addressed keys the V2 pull path resolves
        // (`oci-manifests/<digest>`, `oci-blobs/<digest>`); everything else
        // keeps the generic CAS key. The `artifacts` row below points at the
        // same key in all cases, so the UI/download API keep working.
        let storage_key = match &oci_role {
            OciRole::Blob { digest } => crate::api::handlers::oci_v2::blob_storage_key(digest),
            OciRole::Manifest { .. } => {
                crate::api::handlers::oci_v2::manifest_storage_key(&computed_digest)
            }
            OciRole::NotOci => ArtifactService::storage_key_from_checksum(&sha256_hex),
        };

        if !self.config.dry_run {
            // Check if content already exists (deduplication)
            let exists = repo_storage.exists(&storage_key).await.unwrap_or(false);
            if !exists {
                // Open the temp file as a `ReaderStream` and hand it to
                // `put_stream` so the upload itself is memory-bounded. The
                // previous code called `put_file`, whose default trait impl
                // loaded the whole file into a `Bytes` before forwarding to
                // `put` -- which would OOM the host on a 10 GB Maven artifact
                // even though the download path streamed to disk (#1512
                // review). S3, GCS, and Azure all back `put_stream` with their
                // native streaming upload primitives; filesystem still does a
                // temp-and-rename internally.
                use tokio::io::BufReader;
                use tokio_util::io::ReaderStream;

                // The disk usage threshold (#5191), from its cached reading:
                // an item that would take the volume to the block threshold is
                // not written. The job pauses at the next artifact while the
                // volume stays blocked (`is_paused`).
                let staged = tokio::fs::metadata(&temp_path).await.map(|m| m.len()).ok();
                if let Some(refusal) = crate::services::quota::disk::refusal(staged) {
                    return Err(MigrationError::StorageError(format!(
                        "{} ({})",
                        refusal.message,
                        refusal.code()
                    )));
                }
                let file = tokio::fs::File::open(&temp_path).await.map_err(|e| {
                    MigrationError::StorageError(format!(
                        "Failed to reopen temp file for upload: {e}"
                    ))
                })?;
                let reader = BufReader::with_capacity(256 * 1024, file);
                let stream = ReaderStream::with_capacity(reader, 256 * 1024);
                let mapped = futures::StreamExt::map(stream, |r| {
                    r.map_err(|e| {
                        crate::error::AppError::Storage(format!(
                            "Temp file read error during upload: {e}"
                        ))
                    })
                });
                repo_storage
                    .put_stream(&storage_key, Box::pin(mapped))
                    .await
                    .map_err(|e| MigrationError::StorageError(e.to_string()))?;
            }

            // Insert artifact record into the database
            let repo_id: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM repositories WHERE key = $1")
                    .bind(keys.target.as_str())
                    .fetch_optional(&self.db)
                    .await?;

            if let Some((repository_id,)) = repo_id {
                // #2457: bind the `artifacts` row, the OCI tag/ref registration,
                // and every referenced blob/child-manifest registration into
                // ONE transaction. A migrated Docker tag must never be committed
                // without its backing content: if the referenced-content walk
                // below fails to fetch a blob or child manifest, this whole
                // transaction rolls back (no `oci_tags`, no partial `oci_blobs`)
                // and the item is marked FAILED. For non-OCI formats the
                // transaction just wraps the same INSERT + metadata upsert as
                // before, a behaviour-preserving no-op.
                let mut tx = self.db.begin().await?;
                // Set when this item retires earlier-import rows: the stamp
                // their per-artifact delete steps are owed under (#6581).
                let mut retired_at: Option<chrono::DateTime<chrono::Utc>> = None;
                let filename = extract_name_from_path(artifact_path);
                // Sniff the manifest media type up front (before the
                // artifacts INSERT) so a migrated Docker/OCI manifest stores
                // the same content type the live push path writes
                // (`oci_v2::upsert_manifest_artifact`) instead of the
                // hardcoded `application/octet-stream`. `oci_manifest_body`
                // and `oci_manifest_class` are only `Some` for the
                // `OciRole::Manifest` arm.
                let manifest_content_type = match (&oci_manifest_body, &oci_manifest_class) {
                    (Some(body), Some(class)) => Some(bounded_manifest_media_type(
                        class,
                        crate::api::handlers::oci_v2::stored_media_type_for(
                            class,
                            &crate::api::handlers::oci_v2::resolve_manifest_content_type(
                                None, body,
                            ),
                        ),
                    )),
                    _ => None,
                };
                // Format-aware identity. `(name, version)` is parsed exactly
                // once and threaded through both the `artifacts` row and the
                // catalog entry below, so the two can never disagree.
                let parsed = crate::services::artifact_metadata::parse_name_and_version(
                    package_type,
                    filename,
                    artifact_path,
                );
                // Docker/OCI-aware identity: manifests use the
                // `v2/{image}/manifests/{reference}` + `{image}:{reference}`
                // shape the live push path writes; blobs produce no
                // `artifacts` row at all; every other format keeps the
                // format-aware parser path unchanged.
                let identity = migration_artifact_identity(
                    package_type,
                    &oci_role,
                    manifest_content_type.as_deref(),
                    &parsed,
                    filename,
                    artifact_path,
                    debian_component,
                );

                // Path-traversal guard: the stored path is used verbatim as
                // the load-bearing lookup path, so reject a leading `/` or a
                // `..` segment. For a manifest, `image` comes from source path
                // segments and lands inside the composed path, so the guard
                // applies there too.
                if let Some(identity) = &identity {
                    if has_unsafe_path(&identity.path) {
                        return Err(MigrationError::Other(format!(
                            "Rejected unsafe artifact path: {}",
                            identity.path
                        )));
                    }
                }

                // #4050: stamp the migration origin explicitly. The fill
                // trigger would otherwise record this as a hosted upload into
                // the destination repo, erasing the security-relevant fact
                // that the bytes came from the source system. The
                // immutability trigger keeps an explicitly supplied origin,
                // and the ON CONFLICT refresh below deliberately does NOT
                // touch it: a re-migration must not rewrite the first
                // recorded origin.
                let origin = crate::services::artifact_origin::ArtifactOrigin::migration(
                    &keys.target,
                    client.origin_base_url().as_deref(),
                )
                .to_json();

                let artifact_id: Option<Uuid> = match (&oci_role, &identity) {
                    (OciRole::Manifest { image, reference }, Some(identity)) => {
                        // #3533 F2: a second, different manifest for the same
                        // `(image, reference)` in this job must not silently
                        // replace the first under the shared canonical path.
                        self.reject_conflicting_manifest_identity(
                            item_id,
                            repository_id,
                            keys,
                            artifact_path,
                            image,
                            reference,
                            &identity.path,
                            &sha256_hex,
                        )
                        .await?;
                        // #3533 F3: the SAME upsert the live manifest-PUT path
                        // and the referenced-content walk use, so a pushed and
                        // a migrated manifest are recorded by one code path
                        // (path, name, version, checksum, size, content type,
                        // tombstone resurrection on conflict). `None` uploader:
                        // an imported manifest has no pushing user.
                        let id = crate::api::handlers::oci_v2::upsert_manifest_artifact(
                            &mut *tx,
                            repository_id,
                            image,
                            reference,
                            &computed_digest,
                            &identity.content_type,
                            &storage_key,
                            migration_artifact_size_bytes(
                                &oci_role,
                                oci_manifest_body.as_deref(),
                                content_size as i64,
                            ),
                            None,
                            Some(&origin),
                        )
                        .await?;
                        // #3533 F1: a repository migrated before this fix holds
                        // this manifest under a legacy `<repo_key>/<source
                        // path>` row; retire it now that the canonical row is
                        // in place, so a re-run repairs instead of duplicating.
                        retired_at = retired_at.or(retire_legacy_migration_rows(
                            &mut tx,
                            repository_id,
                            keys,
                            artifact_path,
                            Some(&identity.path),
                            None,
                        )
                        .await?);
                        Some(id)
                    }
                    (OciRole::Blob { .. }, _) | (_, None) => {
                        // Blobs are recorded only in `oci_blobs` below
                        // (mirroring the live push path). A pre-#3533 import
                        // wrote one `artifacts` row per blob — the spurious
                        // flat-listing entries — so retire those here too.
                        retired_at = retired_at.or(retire_legacy_migration_rows(
                            &mut tx,
                            repository_id,
                            keys,
                            artifact_path,
                            None,
                            None,
                        )
                        .await?);
                        None
                    }
                    (OciRole::NotOci, Some(identity)) => {
                        // Resurrect a soft-deleted tombstone on conflict (#2457
                        // F3). The full UNIQUE(repository_id, path) keeps a row
                        // for a deleted artifact with `is_deleted = true`
                        // (`artifact_service::delete`). A prior `DO NOTHING`
                        // left that tombstone deleted on re-import — an orphan
                        // with no live artifacts row. `DO UPDATE ... is_deleted
                        // = false` refreshes the row and clears the tombstone,
                        // matching the live push path (artifact_service.rs).
                        // `content_type` is deliberately not refreshed on
                        // conflict: a re-migration must not downgrade a row a
                        // native publish has since typed (e.g. a `.whl` stored
                        // as `application/zip`).
                        let id: Uuid = sqlx::query_scalar(
                            concat!(
r#"
                            INSERT INTO artifacts (repository_id, path, name, version, size_bytes, checksum_sha256, checksum_sha1, storage_key, content_type, origin)
                            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                            ON CONFLICT (repository_id, path) DO UPDATE SET "#,
crate::services::quarantine_service::upsert_hold_reset_sql!(),
r#"
                                name = EXCLUDED.name,
                                version = EXCLUDED.version,
                                size_bytes = EXCLUDED.size_bytes,
                                checksum_sha256 = EXCLUDED.checksum_sha256,
                                checksum_sha1 = EXCLUDED.checksum_sha1,
                                storage_key = EXCLUDED.storage_key,
                                is_deleted = false,
                                updated_at = NOW(),
                                -- #6525: the same bytes keep their indexing
                                -- time; other bytes drop it. No NOW() stamp:
                                -- the served CEP 47 indexed_timestamp then
                                -- falls back to created_at, which the import
                                -- seeds from the source registry (#6528).
                                indexed_at = CASE
                                    WHEN LOWER(artifacts.checksum_sha256) = LOWER(EXCLUDED.checksum_sha256)
                                    THEN artifacts.indexed_at END,
                                index_pending = false
                            RETURNING id
                            "#,
),
                        )
                        .bind(repository_id)
                        .bind(&identity.path)
                        .bind(&identity.name)
                        .bind(identity.version.as_deref())
                        .bind(content_size as i64)
                        .bind(&sha256_hex)
                        .bind(&sha1_hex)
                        .bind(&storage_key)
                        .bind(&identity.content_type)
                        .bind(&origin)
                        .fetch_one(&mut *tx)
                        .await?;
                        // GHSA-7jgx-44vm-93pr: an import is not an upload and
                        // is not held, but other bytes imported over a row
                        // whose upload hold was still running keep a hold (a
                        // fresh window) instead of being served at once.
                        crate::services::quarantine_service::renew_hold_lapsed_by_reset(
                            &mut tx,
                            repository_id,
                            id,
                        )
                        .await
                        .map_err(|e| MigrationError::Other(e.to_string()))?;
                        // #3654: a repository imported before the fix holds
                        // this artifact under the version-less fallback's
                        // `<repo_key>/<source path>` row. Now that the
                        // canonical row is in place, retire it so a re-run
                        // repairs the path instead of leaving the artifact
                        // listed (and downloadable) twice. Gated on the
                        // checksum — see `retire_legacy_migration_rows` — so a
                        // hand-uploaded row that merely spells the legacy
                        // shape is never touched.
                        retired_at = retired_at.or(retire_legacy_migration_rows(
                            &mut tx,
                            repository_id,
                            keys,
                            artifact_path,
                            Some(&identity.path),
                            Some(&sha256_hex),
                        )
                        .await?);
                        // #4657: a `.deb` an earlier import kept at its source
                        // path outside `pool/<component>/` now lives under
                        // `pool/main/`; retire the old row (same bytes only).
                        if package_type.eq_ignore_ascii_case("debian")
                            && identity.path != artifact_path
                        {
                            retired_at = retired_at.or(retire_rows_at_paths(
                                &mut tx,
                                repository_id,
                                &[artifact_path.to_string()],
                                Some(&identity.path),
                                Some(&sha256_hex),
                            )
                            .await?);
                        }
                        Some(id)
                    }
                };

                // Upsert format-specific package metadata against the row the
                // write above produced or refreshed.
                if let (Some(artifact_id), Some(metadata_json)) = (artifact_id, &extracted_metadata)
                {
                    sqlx::query(
                        "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
                         VALUES ($1, $2, $3) \
                         ON CONFLICT (artifact_id) DO UPDATE \
                         SET metadata = EXCLUDED.metadata",
                    )
                    .bind(artifact_id)
                    .bind(package_type)
                    .bind(metadata_json)
                    .execute(&mut *tx)
                    .await?;
                }

                // #2457: register Docker/OCI content in the OCI index so the
                // migrated image is actually pullable through the V2 API.
                // Reuses the live push path's registration
                // (`persist_tag_and_refs`) so tag rows, index→child edges and
                // manifest→blob edges land exactly as a native `docker push`
                // would write them. Failures propagate as per-item failures
                // (the caller routes them through `fail_item`) — a migrated
                // tag must never be acked without its index registration.
                match &oci_role {
                    OciRole::Blob { digest } => {
                        // Mirrors the monolithic-upload insert in oci_v2:
                        // resurrect a GC-marked blob on conflict.
                        sqlx::query(
                            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                             VALUES ($1, $2, $3, $4) \
                             ON CONFLICT (repository_id, digest) DO UPDATE SET pending_delete_at = NULL",
                        )
                        .bind(repository_id)
                        .bind(digest)
                        .bind(content_size as i64)
                        .bind(&storage_key)
                        .execute(&mut *tx)
                        .await?;
                    }
                    OciRole::Manifest { image, reference } => {
                        let body = oci_manifest_body.as_ref().ok_or_else(|| {
                            MigrationError::Other(
                                "OCI manifest body missing after buffering".to_string(),
                            )
                        })?;
                        let class = oci_manifest_class.as_ref().ok_or_else(|| {
                            MigrationError::Other(
                                "OCI manifest class missing after classification".to_string(),
                            )
                        })?;
                        // Reuse the media type already sniffed for the
                        // artifacts row (the body's own `mediaType`, made
                        // consistent with the content class). Serving a Docker
                        // schema2 body under the OCI media type makes
                        // `docker pull` reject the manifest as a mediaType
                        // mismatch, so the two must agree.
                        let content_type = manifest_content_type.as_ref().ok_or_else(|| {
                            MigrationError::Other("OCI manifest content type missing".to_string())
                        })?;
                        // #2457 ROOT FIX: a Docker/OCI source enumerates only
                        // the tag manifests; the config/layer blobs and per-arch
                        // child manifests they reference are addressed by digest
                        // and never listed, so pre-fix a migrated image was
                        // hollow (blobs + children 404, `docker pull` failed).
                        // Fetch and register that referenced content by digest,
                        // in THIS transaction, so the tag is committed only when
                        // its content is complete. A fetch failure rolls the tag
                        // back and fails the item (fail-closed). Content the
                        // source enumerates as its own items (Artifactory blobs)
                        // is deduped, so this is a no-op there.
                        let walk = crate::services::oci_referenced_content::walk_and_register_referenced_content(
                            &mut tx,
                            &repo_storage,
                            &client,
                            &staging_dir,
                            repository_id,
                            repo_key,
                            image,
                            class,
                            body,
                            &crate::services::oci_referenced_content::WalkCaps::default(),
                            Some(&origin),
                        )
                        .await
                        .map_err(|e| {
                            MigrationError::Other(format!(
                                "Failed to fetch/register content referenced by OCI manifest '{artifact_path}': {e}"
                            ))
                        })?;
                        // The root after its referenced content (#6581): the walk
                        // took the per-digest manifest lock on the root and every
                        // child in one sorted call, so this re-takes nothing new.
                        crate::api::handlers::oci_v2::persist_tag_and_refs_in_tx(
                            &mut tx,
                            repository_id,
                            image,
                            reference,
                            &computed_digest,
                            content_type,
                            class,
                            body,
                        )
                        .await
                        .map_err(|e| {
                            MigrationError::Other(format!(
                                "Failed to register OCI manifest '{artifact_path}' in the index: {e}"
                            ))
                        })?;

                        tracing::debug!(
                            image = %image,
                            reference = %reference,
                            blobs_registered = walk.blobs_registered,
                            children_registered = walk.children_registered,
                            deduped = walk.deduped,
                            "referenced-content walk complete"
                        );
                    }
                    OciRole::NotOci => {}
                }

                tx.commit().await?;

                // #6581: the retired rows are owed the per-artifact delete's
                // remaining steps (recorded in the transaction above); they
                // run once for the whole job, in `finish_fanout_debt`.
                if retired_at.is_some() {
                    self.note_fanout_debt(repository_id);
                }

                // #3925: record the RPM header metadata through the helper the
                // native and generic upload paths share (it also bumps the
                // repository so the repodata cache re-renders). Best-effort:
                // without it the package is still listed, from its filename.
                if let (Some(id), Some(meta)) = (artifact_id, &rpm_metadata) {
                    if let Err(e) = crate::api::handlers::rpm::record_rpm_metadata(
                        &self.db,
                        id,
                        repository_id,
                        meta,
                    )
                    .await
                    {
                        tracing::warn!(
                            path = %artifact_path,
                            error = %e,
                            "could not record RPM header metadata for a migrated package"
                        );
                    }
                }

                // #3927: a GET of this GA's `maven-metadata.xml` during the
                // migration cached the version set as it stood then; drop it so
                // the next resolve sees the version just imported.
                if artifact_id.is_some() {
                    if let Some(meta) = &extracted_metadata {
                        if let (Some(group_id), Some(maven_artifact_id)) = (
                            meta.get("groupId").and_then(|v| v.as_str()),
                            meta.get("artifactId").and_then(|v| v.as_str()),
                        ) {
                            crate::api::handlers::maven::invalidate_maven_metadata_cache(
                                repository_id,
                                group_id,
                                maven_artifact_id,
                            )
                            .await;
                        }
                    }
                }

                // #2676: surface the migrated artifact in the packages
                // catalog. The web UI's Packages tab reads `packages` /
                // `package_versions` (via /api/v1/packages), NOT `artifacts`
                // — every live publish path (nuget, npm, pypi, helm proxy,
                // the OCI manifest-PUT, the generic upload path) populates
                // the catalog after its artifact insert, but the import
                // path only wrote `artifacts` (+ the OCI index tables), so
                // a migrated repository showed artifacts under an empty
                // Packages tab. Reuse the exact shared UPSERT path the live
                // handlers call: it is idempotent (re-running a migration
                // re-upserts the same rows instead of duplicating them) and
                // best-effort by contract (a catalog failure must not fail
                // an item whose content already committed — the wrapper
                // logs and swallows, mirroring the live paths).
                // #4657: a parsed `.deb` gets the native upload's catalog row
                // (with its description), maintainer-script analysis and
                // repository bump instead of the filename-derived entry below.
                if let (Some(id), Some(package)) = (artifact_id, &debian_package) {
                    let (upload, deb_head) = package.parts();
                    crate::api::handlers::debian::record_debian_package_extras(
                        &self.db,
                        repository_id,
                        id,
                        content_size as i64,
                        &sha256_hex,
                        upload,
                        deb_head,
                    )
                    .await;
                }
                let catalog_entry = if debian_package.is_some() {
                    None
                } else {
                    migration_catalog_entry(package_type, artifact_path, &oci_role, &parsed)
                };
                if let Some(entry) = catalog_entry {
                    let size_bytes = match (&oci_role, &oci_manifest_body) {
                        // Docker: size the catalog row like the live push —
                        // config+layers for an image manifest, plus the sum
                        // of already-imported child manifest sizes for a
                        // multi-arch index (whose own body carries no
                        // layers).
                        (OciRole::Manifest { .. }, Some(body)) => {
                            let base = crate::api::handlers::oci_v2::manifest_total_size(body);
                            let child_sum = if matches!(
                                oci_manifest_class,
                                Some(crate::api::handlers::oci_v2::ManifestClass::Index)
                            ) {
                                crate::api::handlers::oci_v2::index_child_artifact_size_sum(
                                    &self.db,
                                    repository_id,
                                    &computed_digest,
                                )
                                .await
                            } else {
                                0
                            };
                            base.saturating_add(child_sum)
                        }
                        _ => content_size as i64,
                    };
                    crate::services::package_service::PackageService::new(self.db.clone())
                        .try_create_or_update_from_artifact(
                            repository_id,
                            &entry.name,
                            &entry.version,
                            size_bytes,
                            &sha256_hex,
                            None,
                            Some(serde_json::json!({ "format": entry.format })),
                        )
                        .await;
                }

                // #2784: index the freshly-imported artifact into OpenSearch
                // so migrated content is searchable/visible immediately. The
                // live upload paths index via `artifact_service`, but the
                // importer writes `artifacts` directly, so without this a
                // migrated repository stayed invisible to search until a
                // manual or startup reindex. Best-effort: a search failure
                // must never fail an item whose content already committed.
                // Blobs have no `artifacts` row, so there is nothing to
                // index; manifests and non-OCI artifacts index under their
                // stored path.
                if let Some(identity) = &identity {
                    self.index_migrated_artifact(repository_id, &identity.path)
                        .await;
                }

                // #7403: an import brings no scan of its own, so a target that
                // scans uploads scans it, behind new uploads, or a
                // `block_unscanned` policy there refuses it for good
                if let Some(id) = artifact_id {
                    crate::services::scanner_service::trigger_scan_of_unscanned_arrival(
                        &self.db,
                        self.scanner.clone(),
                        repository_id,
                        id,
                        crate::services::scan_queue::PRIORITY_BACKFILL,
                    )
                    .await;
                }
            }
        }

        let target_path = build_source_path(keys.target.as_str(), artifact_path);

        tracing::debug!(
            path = %artifact_path,
            size = content_size,
            sha256 = %sha256_hex,
            sha1 = %sha1_hex,
            "Artifact transferred via streaming (no memory buffering)"
        );

        Ok(TransferResult {
            target_path,
            calculated_checksum: Some(sha256_hex.clone()),
            calculated_sha256: Some(sha256_hex),
            calculated_sha1: Some(sha1_hex),
            metadata,
        })
    }

    // ============ User Migration Methods ============

    /// Migrate users from Artifactory to Artifact Keeper
    pub async fn migrate_users(
        &self,
        job_id: Uuid,
        client: Arc<ArtifactoryClient>,
        completed: &mut i32,
        failed: &mut i32,
        skipped: &mut i32,
        _progress_tx: Option<mpsc::Sender<ProgressUpdate>>,
    ) -> Result<(), MigrationError> {
        tracing::info!(job_id = %job_id, "Starting user migration");

        // List users from Artifactory
        let users = client.list_users().await?;

        for user in &users {
            let source_path = format!("user:{}", user.name);

            // Add migration item
            let item_id = self
                .add_migration_item(job_id, MigrationItemType::User, &source_path, 0, None)
                .await?;

            // Check if user has email (required for identity in AK)
            if user.email.is_none() {
                self.migration_service
                    .skip_item(
                        item_id,
                        "User has no email address - cannot migrate without identity",
                    )
                    .await?;
                *skipped += 1;
                continue;
            }

            // Check if user already exists in Artifact Keeper
            let existing: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM users WHERE email = $1")
                .bind(&user.email)
                .fetch_optional(&self.db)
                .await?;

            if existing.is_some() {
                self.migration_service
                    .skip_item(item_id, "User with this email already exists")
                    .await?;
                *skipped += 1;
                continue;
            }

            // Create user in Artifact Keeper
            match self
                .create_user(
                    &user.name,
                    user.email.as_deref(),
                    user.admin.unwrap_or(false),
                )
                .await
            {
                Ok(user_id) => {
                    self.migration_service
                        .complete_item(item_id, &format!("user:{}", user_id), "")
                        .await?;
                    *completed += 1;
                }
                Err(e) => {
                    self.migration_service
                        .fail_item(item_id, &e.to_string())
                        .await?;
                    *failed += 1;
                }
            }

            // Update progress
            self.migration_service
                .update_job_progress(
                    job_id,
                    *completed,
                    *failed,
                    *skipped,
                    0,
                    SourceView::Partial,
                )
                .await?;

            // Throttle
            if self.config.throttle_delay_ms > 0 {
                tokio::time::sleep(tokio::time::Duration::from_millis(
                    self.config.throttle_delay_ms,
                ))
                .await;
            }
        }

        Ok(())
    }

    /// Create a user in Artifact Keeper
    async fn create_user(
        &self,
        username: &str,
        email: Option<&str>,
        is_admin: bool,
    ) -> Result<Uuid, MigrationError> {
        let email = email.ok_or_else(|| MigrationError::ConfigError("Email required".into()))?;

        let user_id: (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO users (username, email, role, status, metadata)
            VALUES ($1, $2, $3, 'active', $4)
            RETURNING id
            "#,
        )
        .bind(username)
        .bind(email)
        .bind(if is_admin { "admin" } else { "user" })
        .bind(serde_json::json!({
            "migrated_from": "artifactory",
            "original_username": username,
        }))
        .fetch_one(&self.db)
        .await?;

        Ok(user_id.0)
    }

    /// Migrate groups from Artifactory to Artifact Keeper
    pub async fn migrate_groups(
        &self,
        job_id: Uuid,
        client: Arc<ArtifactoryClient>,
        completed: &mut i32,
        failed: &mut i32,
        skipped: &mut i32,
        _progress_tx: Option<mpsc::Sender<ProgressUpdate>>,
    ) -> Result<(), MigrationError> {
        tracing::info!(job_id = %job_id, "Starting group migration");

        // List groups from Artifactory
        let groups = client.list_groups().await?;

        for group in &groups {
            let source_path = format!("group:{}", group.name);

            // Add migration item
            let item_id = self
                .add_migration_item(job_id, MigrationItemType::Group, &source_path, 0, None)
                .await?;

            // Check if group already exists
            let existing: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM groups WHERE name = $1")
                .bind(&group.name)
                .fetch_optional(&self.db)
                .await?;

            if existing.is_some() {
                self.migration_service
                    .skip_item(item_id, "Group with this name already exists")
                    .await?;
                *skipped += 1;
                continue;
            }

            // Create group in Artifact Keeper
            match self
                .create_group(&group.name, group.description.as_deref())
                .await
            {
                Ok(group_id) => {
                    self.migration_service
                        .complete_item(item_id, &format!("group:{}", group_id), "")
                        .await?;
                    *completed += 1;
                }
                Err(e) => {
                    self.migration_service
                        .fail_item(item_id, &e.to_string())
                        .await?;
                    *failed += 1;
                }
            }

            // Update progress
            self.migration_service
                .update_job_progress(
                    job_id,
                    *completed,
                    *failed,
                    *skipped,
                    0,
                    SourceView::Partial,
                )
                .await?;
        }

        Ok(())
    }

    /// Create a group in Artifact Keeper
    async fn create_group(
        &self,
        name: &str,
        description: Option<&str>,
    ) -> Result<Uuid, MigrationError> {
        let group_id: (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO groups (name, description, metadata)
            VALUES ($1, $2, $3)
            RETURNING id
            "#,
        )
        .bind(name)
        .bind(description)
        .bind(serde_json::json!({
            "migrated_from": "artifactory",
        }))
        .fetch_one(&self.db)
        .await?;

        Ok(group_id.0)
    }

    /// Migrate permissions from Artifactory to Artifact Keeper
    pub async fn migrate_permissions(
        &self,
        job_id: Uuid,
        client: Arc<ArtifactoryClient>,
        completed: &mut i32,
        failed: &mut i32,
        skipped: &mut i32,
        _progress_tx: Option<mpsc::Sender<ProgressUpdate>>,
    ) -> Result<(), MigrationError> {
        tracing::info!(job_id = %job_id, "Starting permission migration");

        // List permission targets from Artifactory
        let permissions_response = client.list_permissions().await?;

        for permission in &permissions_response.permissions {
            let source_path = format!("permission:{}", permission.name);

            // Add migration item
            let item_id = self
                .add_migration_item(job_id, MigrationItemType::Permission, &source_path, 0, None)
                .await?;

            self.process_permission_target(permission).await?;

            self.migration_service
                .complete_item(item_id, &format!("permission:{}", permission.name), "")
                .await?;
            *completed += 1;

            // Update progress
            self.migration_service
                .update_job_progress(
                    job_id,
                    *completed,
                    *failed,
                    *skipped,
                    0,
                    SourceView::Partial,
                )
                .await?;
        }

        Ok(())
    }

    /// Process a single permission target by iterating its repositories and applying rules
    async fn process_permission_target(
        &self,
        permission: &crate::services::artifactory_client::PermissionTarget,
    ) -> Result<(), MigrationError> {
        let repo = match permission.repo {
            Some(ref r) => r,
            None => return Ok(()),
        };
        let repos = match repo.repositories {
            Some(ref r) => r,
            None => return Ok(()),
        };

        for repo_key in repos {
            let repo_id = match self.lookup_repository_id(repo_key).await? {
                Some(id) => id,
                None => {
                    tracing::warn!(
                        permission = %permission.name,
                        repo = %repo_key,
                        "Repository not found, skipping permission"
                    );
                    continue;
                }
            };

            self.apply_repo_permission_actions(repo_id, repo).await?;
        }

        Ok(())
    }

    /// Look up a repository ID by its key
    async fn lookup_repository_id(&self, repo_key: &str) -> Result<Option<Uuid>, MigrationError> {
        let ak_repo: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM repositories WHERE key = $1")
            .bind(repo_key)
            .fetch_optional(&self.db)
            .await?;
        Ok(ak_repo.map(|(id,)| id))
    }

    /// Apply user and group permission actions for a single repository
    async fn apply_repo_permission_actions(
        &self,
        repo_id: Uuid,
        repo: &crate::services::artifactory_client::PermissionRepo,
    ) -> Result<(), MigrationError> {
        let actions = match repo.actions {
            Some(ref a) => a,
            None => return Ok(()),
        };

        if let Some(ref users) = actions.users {
            for (username, perms) in users {
                self.apply_principal_permissions(repo_id, Some(username), None, perms)
                    .await?;
            }
        }

        if let Some(ref groups) = actions.groups {
            for (group_name, perms) in groups {
                self.apply_principal_permissions(repo_id, None, Some(group_name), perms)
                    .await?;
            }
        }

        Ok(())
    }

    /// Apply mapped permissions for a single user or group principal
    async fn apply_principal_permissions(
        &self,
        repo_id: Uuid,
        username: Option<&str>,
        group_name: Option<&str>,
        perms: &[String],
    ) -> Result<(), MigrationError> {
        for perm in perms {
            let mapped = crate::services::migration_service::MigrationService::map_permission(perm);
            if let Some(mapped_perm) = mapped {
                let _ = self
                    .create_permission_rule(repo_id, username, group_name, mapped_perm)
                    .await;
            }
        }
        Ok(())
    }

    /// Create a permission rule in Artifact Keeper
    async fn create_permission_rule(
        &self,
        repository_id: Uuid,
        username: Option<&str>,
        group_name: Option<&str>,
        permission: &str,
    ) -> Result<(), MigrationError> {
        // Look up user or group ID
        let (user_id, group_id) = if let Some(uname) = username {
            let user: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM users WHERE username = $1")
                .bind(uname)
                .fetch_optional(&self.db)
                .await?;
            (user.map(|u| u.0), None)
        } else if let Some(gname) = group_name {
            let group: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM groups WHERE name = $1")
                .bind(gname)
                .fetch_optional(&self.db)
                .await?;
            (None, group.map(|g| g.0))
        } else {
            return Ok(());
        };

        // Insert permission (ignore duplicates)
        let _ = sqlx::query(
            r#"
            INSERT INTO repository_permissions (repository_id, user_id, group_id, permission)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT DO NOTHING
            "#,
        )
        .bind(repository_id)
        .bind(user_id)
        .bind(group_id)
        .bind(permission)
        .execute(&self.db)
        .await;

        Ok(())
    }

    /// Check if the job has been paused via the database.
    ///
    /// Also pauses a running job while the storage volume is at its disk
    /// block threshold (#5191): the import would fill the disk, and a paused
    /// job resumes where it stopped once space is freed (`/resume`).
    async fn is_paused(&self, job_id: Uuid) -> Result<bool, MigrationError> {
        if crate::services::quota::disk::refusal(None).is_some() {
            let paused = sqlx::query(
                "UPDATE migration_jobs SET status = 'paused', error_summary = $2 \
                 WHERE id = $1 AND status = 'running'",
            )
            .bind(job_id)
            .bind(DISK_PAUSE_SUMMARY)
            .execute(&self.db)
            .await?;
            if paused.rows_affected() > 0 {
                tracing::warn!(
                    job_id = %job_id,
                    "migration paused: storage volume at its disk block threshold; free disk \
                     or add storage, then resume the job"
                );
            }
        }
        let status: (String,) = sqlx::query_as("SELECT status FROM migration_jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&self.db)
            .await?;
        Ok(status.0 == "paused" || status.0 == "cancelled")
    }

    /// The job row's current status, or `None` when the row is gone.
    ///
    /// The interruption/finalization exits read this to name what actually
    /// stopped the run (#3498): the operator's pause and cancel are both
    /// status writes the worker observes through the database, and the row
    /// being deleted mid-run is a third cause that previously hid behind the
    /// other two in the logs.
    async fn job_status(&self, job_id: Uuid) -> Result<Option<String>, MigrationError> {
        let status: Option<(String,)> =
            sqlx::query_as("SELECT status FROM migration_jobs WHERE id = $1")
                .bind(job_id)
                .fetch_optional(&self.db)
                .await?;
        Ok(status.map(|s| s.0))
    }

    /// Resume a paused migration job
    pub async fn resume_job(
        &self,
        job_id: Uuid,
        client: Arc<dyn SourceRegistry>,
        conflict_resolution: ConflictResolution,
        progress_tx: Option<mpsc::Sender<ProgressUpdate>>,
    ) -> Result<(), MigrationError> {
        // Get current progress
        let progress: (i32, i32, i32, i64) = sqlx::query_as(
            "SELECT completed_items, failed_items, skipped_items, transferred_bytes FROM migration_jobs WHERE id = $1"
        )
        .bind(job_id)
        .fetch_one(&self.db)
        .await?;

        tracing::info!(
            job_id = %job_id,
            completed = progress.0,
            "Resuming migration job from checkpoint"
        );

        // Continue processing from checkpoint
        // The implementation would skip already completed items
        self.process_job(job_id, client, conflict_resolution, progress_tx)
            .await
    }
}

/// The `error_summary` of a job paused at the disk block threshold (#5191).
pub(crate) const DISK_PAUSE_SUMMARY: &str = "Paused: server storage nearly full: free disk or add \
     storage (DISK_THRESHOLD_EXCEEDED). Resume the job once usage is below \
     STORAGE_DISK_BLOCK_PERCENT.";

/// Result of a successful artifact transfer.
///
/// Carries both locally computed digests so the caller can compare against
/// whichever algorithm the source advertised (issue #856).
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
struct TransferResult {
    target_path: String,
    /// Legacy alias for `calculated_sha256`, retained so existing callers
    /// that inspect `calculated_checksum` continue to see the sha256 value.
    calculated_checksum: Option<String>,
    calculated_sha256: Option<String>,
    calculated_sha1: Option<String>,
    metadata: Option<std::collections::HashMap<String, Vec<String>>>,
}

/// `user_agent` of the one `download_statistics` row that carries a migrated
/// artifact's last download in the source (#6519).
pub(crate) const SOURCE_LAST_DOWNLOADED_AGENT: &str =
    "artifact-keeper-migration/nexus (lastDownloaded)";

/// Source dates before 2000-01-01 are taken as bogus (an epoch or zero value)
/// and dropped, so they never make an import look old enough for cleanup.
const SOURCE_TIMESTAMP_FLOOR: i64 = 946_684_800;

/// Digests that the source registry declared for an artifact.
///
/// Both fields are optional because sources vary in what they report.
/// Nexus, for example, always returns `sha1` for Maven artifacts but may
/// omit `sha256` for older ones. Keeping them separate lets the worker
/// compare each advertised digest against the matching locally computed
/// value instead of guessing which algorithm to verify against (issue
/// #856).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ExpectedChecksums {
    pub sha256: Option<String>,
    pub sha1: Option<String>,
}

impl ExpectedChecksums {
    /// Returns true when at least one digest was declared.
    #[allow(dead_code)]
    pub fn has_any(&self) -> bool {
        self.sha256.is_some() || self.sha1.is_some()
    }
}

/// Compute both sha256 and sha1 hex digests over the same payload in a
/// single pass over the bytes. Returns `(sha256_hex, sha1_hex)`.
///
/// Kept for test fixtures and any future buffered callers. The streaming
/// `transfer_artifact` path (#1422) hashes chunks incrementally instead of
/// calling this on a full in-memory buffer.
#[allow(dead_code)]
pub(crate) fn compute_dual_checksums(data: &[u8]) -> (String, String) {
    let mut sha256 = Sha256::new();
    sha256.update(data);
    let sha256_hex = hex::encode(sha256.finalize());

    let mut sha1 = Sha1::new();
    sha1.update(data);
    let sha1_hex = hex::encode(sha1.finalize());

    (sha256_hex, sha1_hex)
}

/// Compare each advertised digest against the matching locally computed
/// digest. Returns `None` when verification passes (all advertised digests
/// match, or verification is disabled, or no digests were advertised) and
/// `Some(error_message)` when any advertised digest disagrees with the
/// locally computed value of the same algorithm.
///
/// Comparison is hex and case-insensitive. A missing local digest for an
/// algorithm the source advertised is treated as a verification failure
/// rather than a pass, so we never silently accept an unverified artifact
/// when the user has verification enabled.
pub(crate) fn verify_expected_checksums(
    verify_enabled: bool,
    expected: &ExpectedChecksums,
    actual_sha256: Option<&str>,
    actual_sha1: Option<&str>,
) -> Option<String> {
    if !verify_enabled {
        return None;
    }

    if let Some(exp_sha256) = expected.sha256.as_deref() {
        let exp_norm = exp_sha256.to_ascii_lowercase();
        match actual_sha256 {
            Some(actual) if actual.eq_ignore_ascii_case(&exp_norm) => {}
            Some(actual) => {
                return Some(format!(
                    "Checksum mismatch (sha256): expected {}, got {}",
                    exp_norm, actual
                ));
            }
            None => {
                return Some(format!(
                    "Checksum mismatch (sha256): expected {}, got none",
                    exp_norm
                ));
            }
        }
    }

    if let Some(exp_sha1) = expected.sha1.as_deref() {
        let exp_norm = exp_sha1.to_ascii_lowercase();
        match actual_sha1 {
            Some(actual) if actual.eq_ignore_ascii_case(&exp_norm) => {}
            Some(actual) => {
                return Some(format!(
                    "Checksum mismatch (sha1): expected {}, got {}",
                    exp_norm, actual
                ));
            }
            None => {
                return Some(format!(
                    "Checksum mismatch (sha1): expected {}, got none",
                    exp_norm
                ));
            }
        }
    }

    None
}

/// A source repository requested for migration that could not be turned
/// into a [`RepositoryMigrationConfig`] (typically because the source's
/// repository type or package format isn't recognized by Artifact Keeper).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnsupportedRepo {
    pub repo_key: String,
    pub reason: String,
}

/// Outcome of pre-pass resolution before destination provisioning.
///
/// Each requested key in `process_job`'s `include_repos` list lands in
/// exactly one of the three buckets: it has a valid source-side row and
/// gets turned into a `RepositoryMigrationConfig` (`resolved`); the source
/// has no row with that key (`missing`); or the source row exists but its
/// type/format can't be mapped to a destination config (`unsupported`).
#[derive(Debug, Default)]
pub(crate) struct ResolveRepoPlan {
    pub resolved: Vec<crate::services::migration_service::RepositoryMigrationConfig>,
    pub missing: Vec<String>,
    pub unsupported: Vec<UnsupportedRepo>,
}

/// Match each requested repository key against the source-side repository
/// list and prepare a `RepositoryMigrationConfig` for it.
///
/// An empty `requested` slice is treated as "every repository the source
/// reports" — matching the convention used by include/exclude filter pairs
/// in apt, yum, Bazel, Helm, etc. The previous "empty == migrate nothing"
/// behavior caused jobs submitted with the default `include_repos: []`
/// (which is what the UI sends when no specific repo is picked) to silently
/// complete in ~200ms with `0/0/0`, never enumerating the source and never
/// writing `migration_items` or `migration_reports` rows (issue #1901).
///
/// Pure (no DB, no I/O) so it can be unit-tested end-to-end. The DB-touching
/// `check_repository_conflict` / `create_repository` follow-up runs in
/// `MigrationWorker::process_job` over the `resolved` slice.
pub(crate) fn resolve_repos_for_provisioning(
    requested: &[String],
    source_repos: &[crate::services::artifactory_client::RepositoryListItem],
) -> ResolveRepoPlan {
    let mut plan = ResolveRepoPlan::default();

    if requested.is_empty() {
        for source_repo in source_repos {
            match MigrationService::prepare_repository_migration(source_repo, None) {
                Ok(c) => plan.resolved.push(c),
                Err(e) => plan.unsupported.push(UnsupportedRepo {
                    repo_key: source_repo.key.clone(),
                    reason: e.to_string(),
                }),
            }
        }
        return plan;
    }

    for repo_key in requested {
        let source_repo = match source_repos.iter().find(|r| &r.key == repo_key) {
            Some(r) => r,
            None => {
                plan.missing.push(repo_key.clone());
                continue;
            }
        };
        match MigrationService::prepare_repository_migration(source_repo, None) {
            Ok(c) => plan.resolved.push(c),
            Err(e) => plan.unsupported.push(UnsupportedRepo {
                repo_key: repo_key.clone(),
                reason: e.to_string(),
            }),
        }
    }
    plan
}

/// Take the repositories that `exclude_repos` names out of the plan, and return
/// their keys (#7614).
///
/// It works on the plan and not on the requested keys: an empty request means
/// every repository, so a job that excludes all it includes would otherwise
/// migrate the whole source.
pub(crate) fn apply_repo_exclusions(
    plan: &mut ResolveRepoPlan,
    config: &crate::models::migration::MigrationConfig,
) -> Vec<String> {
    let mut excluded = Vec::new();
    let mut keep = |key: &str| {
        let out = config.excludes_repo(key);
        if out {
            excluded.push(key.to_string());
        }
        !out
    };
    plan.resolved.retain(|c| keep(&c.source_key));
    plan.unsupported.retain(|u| keep(&u.repo_key));
    plan.missing.retain(|k| keep(k));
    excluded
}

/// Reject a mapped target key that a hand-created repository would never be
/// allowed to have.
///
/// `repo_mappings` is the first place an operator supplies a repository key to
/// the import path directly, and the import path does NOT go through
/// `validate_repository_key` — the only two call sites of that validator are
/// repository create and repository rename. So without this check a mapping
/// reaches `create_repository` verbatim and is written to `repositories.key`
/// (no CHECK constraint) and, for filesystem backends, concatenated into
/// `repositories.storage_path` as `{storage_base}/{target_key}`. A `..`
/// segment therefore escapes the configured storage root and migrated bytes
/// land outside it. `FilesystemStorage` sanitizes the object key but never the
/// base path, so it cannot catch this downstream.
///
/// The rules are deliberately identical to `validate_repository_key`: an
/// imported repository must be indistinguishable from one created by hand.
fn validate_mapped_target_key(target: &str) -> Result<(), String> {
    if target.is_empty() || target.len() > 128 {
        return Err("must be 1-128 characters".to_string());
    }
    if !target
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        // Rejects `/`, whitespace, NUL and non-ASCII. The last matters on its
        // own: a Cyrillic `а` renders identically to ASCII `a`, so a homoglyph
        // target is indistinguishable from a real repository in the UI.
        return Err("may only contain ASCII letters, digits, '-', '_' and '.'".to_string());
    }
    if target.starts_with('.') || target.starts_with('-') {
        return Err("may not start with '.' or '-'".to_string());
    }
    if target.contains("..") {
        return Err("may not contain '..'".to_string());
    }
    Ok(())
}

/// Point each mapped repo's `target_key` at its new name (e.g.
/// network-team-python -> network-pypi) so it migrates under that key.
/// Unmapped repos are left alone.
///
/// Fails the whole job on a bad mapping rather than skipping the offending
/// repository: a migration that silently lands under a different name than the
/// operator asked for is worse than one that refuses to start.
pub(crate) fn apply_repo_mappings(
    resolved: &mut [crate::services::migration_service::RepositoryMigrationConfig],
    mappings: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    if mappings.is_empty() {
        return Ok(());
    }

    // Two sources mapped onto one target would transfer both repositories'
    // artifacts into the same destination, colliding by artifact path.
    let mut seen_targets: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for (source, target) in mappings {
        validate_mapped_target_key(target)
            .map_err(|why| format!("repo_mappings target '{target}' is invalid: {why}"))?;
        if let Some(other) = seen_targets.insert(target.as_str(), source.as_str()) {
            return Err(format!(
                "repo_mappings maps both '{other}' and '{source}' onto '{target}'; \
                 two source repositories cannot share one destination"
            ));
        }
    }

    for cfg in resolved.iter_mut() {
        if let Some(target) = mappings.get(&cfg.source_key) {
            cfg.target_key = target.clone();
        }
    }

    // Same collision against an unmapped repo in this job: the check above only
    // sees the mappings, so `a -> b` with `b` also migrating slips past it.
    let mut taken: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for cfg in resolved.iter() {
        match taken.insert(cfg.target_key.as_str(), cfg.source_key.as_str()) {
            Some(other) if other != cfg.source_key => {
                return Err(format!(
                    "'{other}' and '{}' both migrate to '{}'; two source repositories cannot \
                     share one destination",
                    cfg.source_key, cfg.target_key
                ));
            }
            _ => {}
        }
    }

    // A mapping that matched nothing is a typo, an excluded repo, or a repo the
    // source never reported. Staying silent means the operator gets a
    // "successful" migration under the original names.
    let unapplied: Vec<&String> = mappings
        .keys()
        .filter(|k| !resolved.iter().any(|c| &c.source_key == *k))
        .collect();
    if !unapplied.is_empty() {
        tracing::warn!(
            unapplied = ?unapplied,
            "repo_mappings entries matched no repository in this job and were ignored",
        );
    }
    Ok(())
}

/// Determine the final job status based on completed and failed counts.
///
/// - all items failed (failed > 0, completed == 0) → `Failed`
/// - some failed, some succeeded (failed > 0, completed > 0) →
///   `CompletedWithErrors`, so a partial/hollow migration is not surfaced as a
///   clean success (#2457 — the OP saw "completed" over an unpullable import).
///   The per-item counters/report carry which items failed.
/// - nothing failed → `Completed`
pub(crate) fn determine_final_status(
    total_failed: i32,
    total_completed: i32,
) -> MigrationJobStatus {
    match (total_failed > 0, total_completed > 0) {
        (true, false) => MigrationJobStatus::Failed,
        (true, true) => MigrationJobStatus::CompletedWithErrors,
        _ => MigrationJobStatus::Completed,
    }
}

/// Check whether an expected checksum matches an actual checksum.
///
/// Returns true (pass) when verification is disabled, when either value
/// is missing, or when both values are present and equal. This is a thin
/// legacy wrapper retained so callers and tests outside the worker can
/// still perform a single-digest comparison; the worker itself now uses
/// [`verify_expected_checksums`] to compare each advertised digest against
/// the locally computed value of the same algorithm (issue #856).
#[allow(dead_code)]
pub(crate) fn verify_checksums_match(
    verify_enabled: bool,
    expected: &Option<String>,
    actual: &Option<String>,
) -> bool {
    if !verify_enabled {
        return true;
    }
    match (expected, actual) {
        (Some(exp), Some(act)) => exp.eq_ignore_ascii_case(act),
        _ => true,
    }
}

/// Build the artifact path from the directory path and artifact name.
/// When the path is "." (root), the name alone is used.
pub(crate) fn build_artifact_path(path: &str, name: &str) -> String {
    if path == "." {
        name.to_string()
    } else {
        format!("{}/{}", path, name)
    }
}

/// Build the full source path by combining a repository key with an artifact path.
pub(crate) fn build_source_path(repo_key: &str, artifact_path: &str) -> String {
    format!("{}/{}", repo_key, artifact_path)
}

/// Repository-relative path a migrated non-OCI artifact is stored under.
///
/// Two shapes, and no third:
///
/// * `<name>/<version>/<filename>` when the format-aware parser recovered a
///   version — the shape AK's own per-format publish handlers write, which the
///   per-format download lookups depend on (npm's `serve_tarball` matches
///   `path LIKE '<package>/%/<filename>'` with no leading wildcard).
/// * the source-relative `artifact_path` verbatim otherwise — the Maven family
///   (whose group prefix is load-bearing for clients) and every format the
///   version-less fallback covers, `generic`/`raw` foremost among them.
///
/// #3654: that fallback used to prepend `<repo_key>/`, so a Nexus raw
/// repository `applications` holding `corp/1.0/app-1.0.tgz` imported to
/// `applications/corp/1.0/app-1.0.tgz` and had to be downloaded from
/// `/api/v1/repositories/applications/download/applications/corp/1.0/app-1.0.tgz`.
/// The prefix never bought anything: `artifacts` is keyed
/// `UNIQUE(repository_id, path)`, so it is already scoped per repository, and
/// prepending one constant to every version-less row in a repository is an
/// injective rename that can neither create nor remove a collision among them.
/// It could only ever have separated a version-less row from a *versioned*
/// `<name>/<version>/<filename>` row that happened to spell the same string —
/// a coincidence, not a namespace — and for npm it actively *broke* the
/// version-less case, because a JFrog-layout source path
/// `<package>/-/<package>-<version>.tgz` does satisfy `serve_tarball`'s
/// pattern while `<repo_key>/<package>/-/...` cannot. So the prefix is gone for
/// every format rather than kept for some: "paths move as-is" is the whole
/// contract.
fn migration_artifact_path(
    package_type: &str,
    parsed_name: &str,
    version: Option<&str>,
    filename: &str,
    artifact_path: &str,
) -> String {
    match package_type {
        // Maven/sbt/ivy paths include a group prefix
        // (e.g. com/example/artifact/version/file.jar) that clients use
        // verbatim when resolving.
        "maven" | "gradle" | "sbt" | "ivy" => artifact_path.to_string(),
        // #4657: Debian packages live under `pool/<component>/`, the layout
        // `Packages` indexes and `apt` downloads from.
        "debian" => debian_destination_path(artifact_path, None),
        // #6532: a channel is `<subdir>/<file>`, the layout `repodata.json`
        // is built from. `<name>/<version>/<file>` filed the package under a
        // subdir named after it, so no index listed it
        "conda" | "conda_native" => artifact_path.to_string(),
        _ => match version {
            Some(ver) if !ver.is_empty() => format!("{}/{}/{}", parsed_name, ver, filename),
            _ => artifact_path.to_string(),
        },
    }
}

/// Component a migrated `.deb` outside `pool/<component>/` is filed under.
const DEFAULT_DEBIAN_COMPONENT: &str = "main";

/// Whether `file_name` is a Debian binary package.
fn is_debian_package_file(file_name: &str) -> bool {
    [".deb", ".udeb", ".ddeb"]
        .iter()
        .any(|ext| file_name.ends_with(ext))
}

/// Whether a path below `pool/` starts with a Debian pool *prefix* rather
/// than a component: `z/zlib/...` or `libz/libzstd/...`, the
/// `pool/<letter>/<name>/` layout a Nexus apt repository stores its packages
/// in and a mirror of Ubuntu's pool keeps without its component segment
/// (#4740). Read as `pool/<component>/`, the letter became the component and
/// the package was missing from `dists/<dist>/main/`.
fn is_pool_prefix_layout(below_pool: &str) -> bool {
    let mut segments = below_pool.split('/');
    let (Some(prefix), Some(name), Some(_)) = (segments.next(), segments.next(), segments.next())
    else {
        return false;
    };
    let is_prefix = prefix.len() == 1 || (prefix.len() == 4 && prefix.starts_with("lib"));
    is_prefix && name.starts_with(prefix)
}

/// A `deb.component` property value usable as one `pool/<component>/` path
/// segment, or `None` (the path then decides, as without the property).
fn valid_debian_component(value: &str) -> Option<&str> {
    let value = value.trim();
    let ok = !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'));
    ok.then_some(value)
}

/// The component an Artifactory item's properties record for it (#4740):
/// the first usable `deb.component` value.
fn debian_component_from_properties(
    properties: &std::collections::HashMap<String, Vec<String>>,
) -> Option<String> {
    properties
        .get("deb.component")?
        .iter()
        .find_map(|v| valid_debian_component(v))
        .map(str::to_string)
}

/// Where a Debian repository's file is stored (#4657, #4740).
///
/// A binary package is filed under `pool/<component>/`, the layout the Debian
/// handler indexes. The component is, in order: `component` (the source's
/// `deb.component` property, see [`debian_component_from_properties`]); the
/// path's own `pool/<component>/` segment; and [`DEFAULT_DEBIAN_COMPONENT`]
/// for a path with no component segment, such as Artifactory's "Set Me Up"
/// `pool/<file>.deb` or the `pool/<letter>/<name>/` layout of a Nexus apt
/// repository (see [`is_pool_prefix_layout`]). The source path, minus a
/// leading `pool/`, follows the component unless it already starts with it.
/// Every other file keeps its path.
pub(crate) fn debian_destination_path(artifact_path: &str, component: Option<&str>) -> String {
    let filename = artifact_path.rsplit('/').next().unwrap_or(artifact_path);
    if !is_debian_package_file(filename) {
        return artifact_path.to_string();
    }
    let rest = artifact_path.trim_start_matches('/');
    let rest = rest.strip_prefix("pool/").unwrap_or(rest);
    let component = match component {
        Some(component) => component,
        None if crate::api::handlers::debian::staged_package_target(artifact_path).is_some()
            && !is_pool_prefix_layout(rest) =>
        {
            return artifact_path.to_string();
        }
        None => DEFAULT_DEBIAN_COMPONENT,
    };
    match rest.strip_prefix(component) {
        Some(below) if below.starts_with('/') => format!("pool/{rest}"),
        _ => format!("pool/{component}/{rest}"),
    }
}

/// The path the duplicate check looks an item up under: a `.deb`'s
/// destination (#4740) or the destination path composed by
/// [`migration_destination_path`] (#6197), so re-runs for formats whose
/// stored layout differs from the source path (such as PyPI or npm) match
/// the already-imported `artifacts.path`.
fn duplicate_lookup_path(
    package_type: &str,
    artifact_path: &str,
    debian_component: Option<&str>,
) -> String {
    if package_type.eq_ignore_ascii_case("debian") {
        debian_destination_path(artifact_path, debian_component)
    } else {
        migration_destination_path(package_type, artifact_path)
    }
}

/// The path [`migration_artifact_path`] will store `artifact_path` under,
/// derived from the source-relative path alone.
///
/// Used by the duplicate check, which runs before the bytes are downloaded and
/// therefore has only the source listing to work from. Kept next to
/// [`migration_artifact_path`] so the two cannot drift: whatever the writer
/// composes, the duplicate check looks for.
fn migration_destination_path(package_type: &str, artifact_path: &str) -> String {
    let filename = extract_name_from_path(artifact_path);
    let parsed = crate::services::artifact_metadata::parse_name_and_version(
        package_type,
        filename,
        artifact_path,
    );
    migration_artifact_path(
        package_type,
        &parsed.name,
        parsed.version.as_deref(),
        filename,
        artifact_path,
    )
}

/// Identity of the `artifacts` row a migrated artifact should produce.
///
/// `None` means the artifact must NOT produce an `artifacts` row. Docker/OCI
/// layer and config blobs fall into this case: the live push path records
/// them only in `oci_blobs`, never in `artifacts` (see
/// `oci_v2::handle_put_manifest`), so a migrated blob's `artifacts` row would
/// be a spurious entry in the flat listing that a natively-pushed repository
/// never shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MigratedArtifactIdentity {
    pub(crate) path: String,
    pub(crate) name: String,
    pub(crate) version: Option<String>,
    pub(crate) content_type: String,
}

/// Compute the `artifacts`-row identity for a migrated artifact.
///
/// Docker/OCI manifests reuse the exact shape the live push path writes
/// (`oci_v2::upsert_manifest_artifact`): `v2/{image}/manifests/{reference}`
/// for the path, `{image}:{reference}` for the name, the reference as the
/// version, and the sniffed manifest media type for the content type. Non-OCI
/// artifacts keep the format-aware parser path unchanged, including the
/// `application/octet-stream` content type: each publish path owns its own
/// stored MIME mapping (`maven.rs`, `sbt.rs`, ...) and the per-format download
/// handlers derive the served type at request time, so the importer does not
/// keep a competing table of its own.
///
/// `parsed` is the `(name, version)` the caller parsed once for this item; it
/// is threaded through so the `artifacts` row and the catalog entry can never
/// be derived from two separate parses.
pub(crate) fn migration_artifact_identity(
    package_type: &str,
    oci_role: &OciRole,
    manifest_content_type: Option<&str>,
    parsed: &crate::services::artifact_metadata::ParsedArtifact,
    filename: &str,
    artifact_path: &str,
    debian_component: Option<&str>,
) -> Option<MigratedArtifactIdentity> {
    match oci_role {
        OciRole::Blob { .. } => None,
        OciRole::Manifest { image, reference } => Some(MigratedArtifactIdentity {
            path: format!("v2/{}/manifests/{}", image, reference),
            name: format!("{}:{}", image, reference),
            version: Some(reference.clone()),
            content_type: manifest_content_type
                .unwrap_or("application/octet-stream")
                .to_string(),
        }),
        OciRole::NotOci => {
            let path = if package_type == "debian" {
                debian_destination_path(artifact_path, debian_component)
            } else {
                migration_artifact_path(
                    package_type,
                    &parsed.name,
                    parsed.version.as_deref(),
                    filename,
                    artifact_path,
                )
            };
            Some(MigratedArtifactIdentity {
                path,
                name: parsed.name.clone(),
                version: parsed.version.clone(),
                content_type: "application/octet-stream".to_string(),
            })
        }
    }
}

/// Size (in bytes) to record on the `artifacts` row for a migrated artifact.
///
/// A Docker/OCI manifest's `artifacts.size_bytes` is the sum of its referenced
/// config and layer sizes (matching the live push path's
/// [`crate::api::handlers::oci_v2::manifest_total_size`]), not the manifest
/// body's own byte count — the body is a few hundred bytes of JSON while the
/// image it references is far larger on disk. Everything else keeps the
/// transferred byte count.
pub(crate) fn migration_artifact_size_bytes(
    oci_role: &OciRole,
    oci_manifest_body: Option<&[u8]>,
    content_size: i64,
) -> i64 {
    match (oci_role, oci_manifest_body) {
        (OciRole::Manifest { .. }, Some(body)) => {
            crate::api::handlers::oci_v2::manifest_total_size(body)
        }
        _ => content_size,
    }
}

/// Row shape for loading a just-committed migrated artifact (joined with its
/// repository) to build an OpenSearch [`ArtifactDocument`] (#2784).
#[derive(Debug, sqlx::FromRow)]
struct MigratedArtifactIndexRow {
    id: Uuid,
    name: String,
    path: String,
    version: Option<String>,
    content_type: String,
    size_bytes: i64,
    created_at: chrono::DateTime<chrono::Utc>,
    download_count: i64,
    repository_key: String,
    repository_name: String,
    format: String,
    is_public: bool,
}

/// The `packages`-catalog identity of a migrated artifact, or `None` when
/// the artifact must not produce a catalog row (#2676).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogEntry {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) format: String,
}

/// Decide whether a migrated artifact gets a `packages`/`package_versions`
/// row and under what identity, mirroring the live publish paths (#2676):
///
/// - Docker/OCI: only tag manifests are user-facing versions — the catalog
///   row is `<image>@<tag>`, exactly like the live manifest-PUT handler.
///   Digest-addressed child manifests and layer/config blobs are skipped
///   (mirrors the live path's `oci_reference_is_tag` filter).
/// - Maven/Gradle: the live upload handler catalogues `groupId:artifactId`
///   at the directory version, and `parse_name_and_version` recovers only the
///   artifactId, so the coordinate is read back out of `artifact_path` with
///   the same derivation the catalog backfill uses
///   ([`backfill_catalog_coordinates`]). Checksum sidecars and
///   `maven-metadata.xml` get no row. Skipping the whole family left a
///   migrated Maven repository with an empty Packages tab (#4691).
/// - SBT/Ivy: skipped (their layout is not a Maven GAV path).
/// - Everything else (helm, nuget, npm, pypi, generic, ...): a row is
///   written whenever the importer recovered a version, under the same
///   `(name, version)` the artifact row itself carries.
///
/// [`backfill_catalog_coordinates`]: crate::services::package_service::backfill_catalog_coordinates
pub(crate) fn migration_catalog_entry(
    package_type: &str,
    artifact_path: &str,
    oci_role: &OciRole,
    parsed: &crate::services::artifact_metadata::ParsedArtifact,
) -> Option<CatalogEntry> {
    match oci_role {
        OciRole::Blob { .. } => None,
        OciRole::Manifest { image, reference } => {
            if crate::api::handlers::oci_v2::oci_reference_is_tag(reference) {
                Some(CatalogEntry {
                    name: image.clone(),
                    version: reference.clone(),
                    format: "docker".to_string(),
                })
            } else {
                None
            }
        }
        OciRole::NotOci => {
            let pt = package_type.to_lowercase();
            if matches!(pt.as_str(), "maven" | "gradle") {
                let (name, version) =
                    crate::services::package_service::backfill_catalog_coordinates(
                        &pt,
                        artifact_path,
                        &parsed.name,
                        parsed.version.as_deref(),
                    )?;
                return Some(CatalogEntry {
                    name,
                    version,
                    format: pt,
                });
            }
            if matches!(pt.as_str(), "sbt" | "ivy") {
                return None;
            }
            let version = parsed.version.clone()?;
            Some(CatalogEntry {
                name: parsed.name.clone(),
                version,
                format: pt,
            })
        }
    }
}

/// Whether `artifact_path` is an index the source registry generates for a
/// format whose index Artifact Keeper builds itself from the imported rows.
///
/// Debian (#4657): everything under `dists/`. CRAN (#2525): `PACKAGES`,
/// `PACKAGES.gz`, `PACKAGES.rds` and `PACKAGES.json` under `src/contrib/` or `bin/.../contrib/<r-version>/`. AK's
/// CRAN handler lists every `artifacts` row of the repository, so a copied
/// `PACKAGES` file would appear in the served index as a package called
/// `PACKAGES` with no version.
pub(crate) fn is_source_generated_index(package_type: &str, artifact_path: &str) -> bool {
    // Debian (#4657): everything under `dists/` (`Release`, `InRelease`,
    // `Packages*`, `by-hash/...`) is the source's APT index, signed with the
    // source's key. AK renders and signs its own from the `pool/` rows, so the
    // copies were only clutter in the artifact list.
    if package_type.eq_ignore_ascii_case("debian") {
        return artifact_path.trim_start_matches('/').starts_with("dists/");
    }
    if !package_type.eq_ignore_ascii_case("cran") {
        return false;
    }
    let filename = artifact_path.rsplit('/').next().unwrap_or(artifact_path);
    matches!(
        filename,
        "PACKAGES" | "PACKAGES.gz" | "PACKAGES.rds" | "PACKAGES.json"
    )
}

/// The `artifact_metadata` document a live `mvn deploy` stores for a Maven
/// file, derived from its repository path (#3927).
///
/// `maven-metadata.xml` for a hosted repository is generated from
/// `artifact_metadata` rows with `format = 'maven'` keyed on
/// `groupId`/`artifactId` (`handlers::maven::load_maven_metadata_entry`), so an
/// imported coordinate without such a row is invisible to LATEST/RELEASE
/// resolution. This builds the same `groupId`/`artifactId`/`version`/
/// `extension`(/`classifier`) shape the upload handler writes.
///
/// Returns `None` for non-Maven formats, for paths that do not parse as
/// `group/artifact/version/file`, and for the metadata document and checksum
/// sidecars themselves: those live beside a coordinate rather than being one,
/// and parsing `com/ex/lib/maven-metadata.xml` as a GAV would invent a
/// version called `lib`.
pub(crate) fn migration_maven_metadata(
    package_type: &str,
    artifact_path: &str,
) -> Option<serde_json::Value> {
    if !package_type.eq_ignore_ascii_case("maven") {
        return None;
    }
    let filename = artifact_path.rsplit('/').next().unwrap_or(artifact_path);
    let lower = filename.to_ascii_lowercase();
    if lower.starts_with("maven-metadata")
        || [".md5", ".sha1", ".sha256", ".sha512", ".asc"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
    {
        return None;
    }
    let coords = crate::formats::maven::MavenHandler::parse_coordinates(artifact_path).ok()?;
    if coords.group_id.is_empty() {
        return None;
    }
    let mut meta = serde_json::json!({
        "groupId": coords.group_id,
        "artifactId": coords.artifact_id,
        "version": coords.version,
        "extension": coords.extension,
    });
    if let Some(classifier) = coords.classifier {
        meta["classifier"] = serde_json::Value::String(classifier);
    }
    Some(meta)
}

/// Reject artifact paths that could escape the repository root once stored
/// verbatim. The migration now persists the raw external path as the
/// load-bearing `path`, so a crafted export with a leading `/` or a `..`
/// segment must never reach the INSERT.
fn has_unsafe_path(path: &str) -> bool {
    path.starts_with('/') || path.split('/').any(|seg| seg == "..")
}

/// Whether a destination package type is served by the OCI handler and
/// therefore needs format-aware registration into the OCI index during
/// import (#2457). Resolved through [`RepositoryFormat::handler_key`] — the
/// registry's one definition of which formats are OCI — so `podman`,
/// `buildx`, `oras`, `wasm_oci` and `helm_oci` imports take the same path as
/// `docker`/`oci` instead of the generic one (#3533).
///
/// [`RepositoryFormat::handler_key`]: crate::models::repository::RepositoryFormat::handler_key
pub(crate) fn is_oci_package_type(package_type: &str) -> bool {
    // `oci` is the handler key itself, not a format key; migration configs
    // have always been allowed to name it directly.
    package_type.eq_ignore_ascii_case("oci")
        || crate::models::repository::RepositoryFormat::ALL
            .iter()
            .find(|format| format.as_key().eq_ignore_ascii_case(package_type))
            .is_some_and(|format| format.handler_key() == "oci")
}

/// Paths a repository migrated before #3533/#3654 recorded for
/// `artifact_path`. The version-less `migration_artifact_path` fallback wrote
/// `<target_key>/<source path>`; a job that read the source under a
/// different key (`repo_mappings`) may also carry `<source_key>/<source
/// path>`. Neither is a shape the live push path ever writes for a
/// Docker/OCI repository, so retiring them cannot touch a pushed row; for
/// every other format `require_checksum` supplies that guarantee instead (see
/// [`retire_legacy_migration_rows`]).
fn legacy_migration_paths(keys: &RepoKeys, artifact_path: &str) -> Vec<String> {
    let mut paths = vec![build_source_path(keys.target.as_str(), artifact_path)];
    let by_source = build_source_path(keys.source.as_str(), artifact_path);
    if by_source != paths[0] {
        paths.push(by_source);
    }
    paths
}

/// #3533 F1 / #3654: soft-delete the pre-fix `artifacts` rows for this source
/// item once its canonical registration has landed in the same transaction.
/// Soft-delete is the repository's own delete (`artifact_service::delete`):
/// the usage-ledger trigger stops billing the row and the CAS object it
/// pointed at is reclaimed by GC. `keep_path` is the canonical row just
/// written (never retired even if a legacy shape happens to equal it).
/// Returns the stamp the retired rows' per-artifact delete steps are owed
/// under (#6581), or `None` when nothing was retired.
///
/// `require_checksum`, when set, additionally restricts the retirement to rows
/// whose `checksum_sha256` equals the bytes just imported. Docker/OCI passes
/// `None` because the live push path can never have written a legacy-shaped
/// row in the first place, so path alone identifies a pre-fix import. No such
/// guarantee exists for a `generic` repository, where `<repo_key>/<path>` is a
/// perfectly legal coordinate somebody may have uploaded by hand — the very
/// workaround #3654's reporter describes. Requiring the checksum to match
/// makes the retirement provably the same object the canonical row now holds,
/// so the worst case is a stale legacy row left behind rather than a native
/// upload silently deleted.
///
/// Retiring a CAS-keyed row is safe for the bytes: `storage_key` is
/// `ArtifactService::storage_key_from_checksum`, i.e. identical on both rows,
/// and `storage_gc_service::ORPHAN_PREDICATE_SQL` treats an object as an
/// orphan only when NO live `artifacts` row shares its `storage_key`. The
/// canonical row is live and shares it, so GC cannot reclaim the object.
async fn retire_legacy_migration_rows(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    repository_id: Uuid,
    keys: &RepoKeys,
    artifact_path: &str,
    keep_path: Option<&str>,
    require_checksum: Option<&str>,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, sqlx::Error> {
    let legacy = legacy_migration_paths(keys, artifact_path);
    retire_rows_at_paths(tx, repository_id, &legacy, keep_path, require_checksum).await
}

/// Soft-delete the live rows at `paths` (except `keep_path`, and only those
/// holding `require_checksum` when given). The statement behind
/// [`retire_legacy_migration_rows`], also used for a `.deb` a pre-#4657
/// import stored outside `pool/<component>/` (see [`debian_destination_path`]).
/// When it retires anything, the per-artifact delete's remaining steps are
/// recorded as owed in the same transaction (#6581); the caller runs them
/// with the returned stamp once it commits.
async fn retire_rows_at_paths(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    repository_id: Uuid,
    paths: &[String],
    keep_path: Option<&str>,
    require_checksum: Option<&str>,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE artifacts SET is_deleted = true, updated_at = NOW() \
         WHERE repository_id = $1 AND is_deleted = false \
           AND path = ANY($2) AND ($3::text IS NULL OR path <> $3) \
           AND ($4::text IS NULL OR checksum_sha256 = $4)",
    )
    .bind(repository_id)
    .bind(paths)
    .bind(keep_path)
    .bind(require_checksum)
    .execute(&mut **tx)
    .await?;
    let retired = result.rows_affected();
    if retired > 0 {
        tracing::info!(
            repository_id = %repository_id,
            paths = ?paths,
            retired,
            "retired legacy-shaped artifacts rows from an earlier import"
        );
        let deleted_at =
            crate::services::lifecycle_service::owe_fanout_in_tx(tx, repository_id).await?;
        return Ok(Some(deleted_at));
    }
    Ok(None)
}

/// `artifacts.content_type` is `VARCHAR(255)`. The manifest media type is
/// sniffed from the body's own `mediaType`, which is checked for header
/// safety but never for length, so an over-long value would fail the row
/// write with a raw Postgres error and roll back the whole item (tag, blobs
/// and refs). Fall back to the canonical media type for the manifest's
/// class instead: the class is decided from the body's structure, not its
/// `mediaType`, so the fallback can never disagree with the content.
pub(crate) const MAX_STORED_CONTENT_TYPE_LEN: usize = 255;

pub(crate) fn bounded_manifest_media_type(
    class: &crate::api::handlers::oci_v2::ManifestClass,
    media_type: String,
) -> String {
    if media_type.len() <= MAX_STORED_CONTENT_TYPE_LEN {
        return media_type;
    }
    match class {
        crate::api::handlers::oci_v2::ManifestClass::Index => {
            crate::formats::oci::media_types::OCI_INDEX.to_string()
        }
        _ => crate::formats::oci::media_types::OCI_MANIFEST.to_string(),
    }
}

/// Normalize a digest-shaped path segment to the canonical `sha256:<hex>`
/// form. Accepts both the Artifactory filesystem form (`sha256__<hex>`) and
/// the registry form (`sha256:<hex>`); returns `None` for anything else
/// (including non-lowercase or wrong-length hex), so a tag that merely
/// *looks* digest-ish is left alone.
pub(crate) fn normalize_digest_segment(segment: &str) -> Option<String> {
    let hex = segment
        .strip_prefix("sha256__")
        .or_else(|| segment.strip_prefix("sha256:"))?;
    if hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Some(format!("sha256:{hex}"))
    } else {
        None
    }
}

/// Role a Docker/OCI source artifact plays in the OCI index, derived from
/// the source path layout (#2457).
///
/// Both supported source layouts are recognized by shape:
/// - Artifactory: `<image>/<reference>/manifest.json`,
///   `<image>/<reference>/list.manifest.json` (the `<reference>` folder is a
///   tag or a content-addressed `sha256__<hex>` folder), and layer/config
///   blobs stored as `.../sha256__<hex>` files.
/// - Nexus: `v2/<image>/manifests/<reference>` and blobs enumerated as
///   `v2/.../blobs/sha256:<hex>`.
///
/// Whether a manifest is an image or an index is NOT decided here — that
/// classification comes from the downloaded bytes
/// ([`crate::api::handlers::oci_v2::classify_manifest`]), never the filename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OciRole {
    /// A manifest (image or index). `image` is the image name within the
    /// destination repository; `reference` is a tag or a `sha256:<hex>`
    /// digest.
    Manifest { image: String, reference: String },
    /// A layer or config blob addressed by `sha256:<hex>` digest.
    Blob { digest: String },
    /// Not recognizably part of a Docker/OCI source layout; the artifact
    /// takes the generic import path unchanged.
    NotOci,
}

/// Classify a Docker/OCI source artifact path into its [`OciRole`].
///
/// Only called for docker/oci destination repositories; every other format
/// bypasses this entirely (see [`is_oci_package_type`]). Unrecognized shapes
/// return [`OciRole::NotOci`] and fall through to the generic import path,
/// which matches the pre-#2457 behavior byte-for-byte.
pub(crate) fn classify_oci_source_artifact(artifact_path: &str) -> OciRole {
    let segments: Vec<&str> = artifact_path.split('/').filter(|s| !s.is_empty()).collect();
    let Some((&last, dirs)) = segments.split_last() else {
        return OciRole::NotOci;
    };

    // Blob shapes. Artifactory stores layer/config blobs as `sha256__<hex>`
    // files; Nexus enumerates them under a `blobs/` segment as
    // `blobs/sha256:<hex>`.
    if last.starts_with("sha256__") {
        if let Some(digest) = normalize_digest_segment(last) {
            return OciRole::Blob { digest };
        }
    }
    if dirs.last() == Some(&"blobs") {
        if let Some(digest) = normalize_digest_segment(last) {
            return OciRole::Blob { digest };
        }
    }

    // Artifactory manifest shape: `<image>/<reference>/(list.)manifest.json`.
    // A content-addressed `sha256__<hex>` reference folder (multi-arch child
    // manifest) normalizes to a digest reference; anything else is a tag.
    if last == "manifest.json" || last == "list.manifest.json" {
        if let Some((&ref_seg, image_segs)) = dirs.split_last() {
            if !image_segs.is_empty() {
                let reference =
                    normalize_digest_segment(ref_seg).unwrap_or_else(|| ref_seg.to_string());
                return OciRole::Manifest {
                    image: image_segs.join("/"),
                    reference,
                };
            }
        }
        return OciRole::NotOci;
    }

    // Nexus manifest shape: `v2/<image>/manifests/<reference>`. Strip the
    // registry-API prefix segments (`v2`, and the `-` catch-all namespace)
    // so `image` matches what a client pulls through AK's own V2 endpoint.
    if dirs.last() == Some(&"manifests") {
        let mut image_segs = &dirs[..dirs.len() - 1];
        if image_segs.first() == Some(&"v2") {
            image_segs = &image_segs[1..];
        }
        if image_segs.first() == Some(&"-") {
            image_segs = &image_segs[1..];
        }
        if !image_segs.is_empty() {
            let reference = normalize_digest_segment(last).unwrap_or_else(|| last.to_string());
            return OciRole::Manifest {
                image: image_segs.join("/"),
                reference,
            };
        }
    }

    OciRole::NotOci
}

/// Detect Docker/OCI manifest paths laid out by Artifactory's filesystem
/// layout (`.../sha256__<digest>/manifest.json` or `.../list.manifest.json`).
///
/// Used purely for logging context when initiating a download attempt of a
/// manifest, since manifest downloads require the source repo to be offline
/// for Artifactory to surface them via the storage API.
fn is_docker_manifest_path(artifact_path: &str) -> bool {
    artifact_path.contains("/sha256__")
        && (artifact_path.ends_with("/manifest.json")
            || artifact_path.ends_with("/list.manifest.json"))
}

/// Detect cache-only artifacts from Artifactory remote cache repositories.
///
/// These are metadata/index files that exist in AQL but cannot be downloaded via HTTP
/// because they are:
/// 1. Dynamically generated during cache revalidation
/// 2. Index files (e.g., Debian Release files, Cargo config, PyPI index pages)
/// 3. Expired cache entries that cannot be revalidated with upstream
///
/// Skipping these prevents failed migration items while preserving actual downloadable
/// artifacts (packages, blobs, tarballs, etc.)
fn should_skip_cache_only_artifact(
    package_type: &str,
    repo_key: &str,
    artifact_path: &str,
) -> bool {
    let repo_lower = repo_key.to_lowercase();
    let path_lower = artifact_path.to_lowercase();

    // Use the normalized package type: Helm OCI repositories can have arbitrary
    // names. Retain the repository-name fallback for legacy migration configs.
    // Only cache metadata manifests qualify, never blob payloads.
    if (is_oci_package_type(package_type)
        || repo_lower.contains("docker")
        || repo_lower.contains("oci"))
        && path_lower.contains("sha256__")
        && (path_lower.ends_with("/manifest.json") || path_lower.ends_with("/list.manifest.json"))
    {
        return true;
    }

    // PyPI cache: simple index HTML files
    if repo_lower.contains("pypi")
        && path_lower.starts_with(".pypi/")
        && path_lower.ends_with(".html")
    {
        return true;
    }

    // Cargo cache: auto-generated registry-root config.json. Match the EXACT
    // root path "config.json" (no slashes), not any nested path that happens
    // to end with config.json, otherwise we would skip real crate artifacts
    // that ship a config.json inside their tarball.
    if repo_lower.contains("cargo") && artifact_path == "config.json" {
        return true;
    }

    // Debian/Apt/Ubuntu repository metadata and package indices
    let is_deb_metadata = path_lower.ends_with("release")
        || path_lower.ends_with("release.gpg")
        || path_lower.ends_with("inrelease")
        || path_lower.ends_with("packages.gz")
        || path_lower.ends_with("packages.bz2")
        || path_lower.ends_with("packages.xz")
        || path_lower.ends_with("packages")
        || path_lower.ends_with("packages.dir")
        || path_lower.ends_with("contents.gz")
        || path_lower.ends_with("contents");

    if is_deb_metadata
        && (repo_lower.contains("debian")
            || repo_lower.contains("apt")
            || repo_lower.contains("ubuntu")
            || repo_lower.contains("bazel"))
    {
        return true;
    }

    false
}

/// Decide whether a failed transfer should be marked as skipped (versus
/// failed) so the item stays eligible for a future migration run.
///
/// The combined predicate is intentionally narrow: only when the source
/// reports the artifact as currently missing AND the (format, repo, path) tuple
/// matches the known cache-only metadata layout. Anything else surfaces
/// as a hard failure so genuine outages stay visible.
fn should_skip_failed_cache_artifact(
    err_msg: &str,
    package_type: &str,
    repo_key: &str,
    artifact_path: &str,
) -> bool {
    err_msg.contains("Artifact not found")
        && should_skip_cache_only_artifact(package_type, repo_key, artifact_path)
}

/// Build the user-facing reason string recorded on migration items that
/// were skipped because their cache entry is currently unavailable.
fn build_cache_skip_reason(err_msg: &str) -> String {
    format!(
        "{err_msg} | Cache metadata/index artifact is currently unavailable from source. Skipped for this run only; rerun migration when source cache entry becomes available."
    )
}

/// Extract the file name from an artifact path.
/// Returns the portion after the last '/' separator, or the entire
/// string if no separator is present.
pub(crate) fn extract_name_from_path(artifact_path: &str) -> &str {
    artifact_path.rsplit('/').next().unwrap_or(artifact_path)
}

/// Decide whether a duplicate artifact row should be treated as already
/// present (return `true` -> skip the transfer) or processed (return
/// `false` -> proceed with the upload).
///
/// Pure, DB-free predicate extracted from `check_artifact_duplicate` so the
/// branch table is exercised by inline tests without standing up Postgres.
///
/// Rules, in order:
/// - `Overwrite` and `Rename` always re-process the artifact.
/// - For `Skip`, prefer the strongest declared digest:
///   - sha256: exact match against the stored sha256.
///   - sha1 (no sha256 declared): exact match against the stored sha1 if
///     present; if the stored row has no sha1, treat the path collision as
///     a duplicate (avoids endless remigration loops on legacy rows).
///   - Neither digest declared: treat as duplicate by path.
pub(crate) fn decide_duplicate_match(
    expected: &ExpectedChecksums,
    existing_sha256: &str,
    existing_sha1: Option<&str>,
    conflict_resolution: ConflictResolution,
) -> bool {
    match conflict_resolution {
        ConflictResolution::Overwrite | ConflictResolution::Rename => false,
        ConflictResolution::Skip => {
            if let Some(expected_sha256) = expected.sha256.as_deref() {
                expected_sha256 == existing_sha256
            } else if let Some(expected_sha1) = expected.sha1.as_deref() {
                existing_sha1.is_none_or(|s| s == expected_sha1)
            } else {
                true
            }
        }
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_conflict_resolution_from_str() {
        assert_eq!(
            ConflictResolution::from_str("skip"),
            ConflictResolution::Skip
        );
        assert_eq!(
            ConflictResolution::from_str("overwrite"),
            ConflictResolution::Overwrite
        );
        assert_eq!(
            ConflictResolution::from_str("rename"),
            ConflictResolution::Rename
        );
        assert_eq!(
            ConflictResolution::from_str("unknown"),
            ConflictResolution::Skip
        );
    }

    #[test]
    fn test_worker_config_default() {
        let config = WorkerConfig::default();
        assert_eq!(config.concurrency, 4);
        assert_eq!(config.max_retries, 3);
        assert!(config.verify_checksums);
    }

    // -----------------------------------------------------------------------
    // WorkerConfig - all fields
    // -----------------------------------------------------------------------

    #[test]
    fn test_worker_config_default_all_fields() {
        let config = WorkerConfig::default();
        assert_eq!(config.concurrency, 4);
        assert_eq!(config.throttle_delay_ms, 100);
        assert_eq!(config.max_retries, 3);
        assert_eq!(config.batch_size, 1000);
        assert!(config.verify_checksums);
        assert!(!config.dry_run);
    }

    // -----------------------------------------------------------------------
    // should_fetch_next_page (#671 pagination fix)
    // -----------------------------------------------------------------------

    #[test]
    fn test_should_fetch_next_page_full_page_continues() {
        assert!(should_fetch_next_page(1000));
        assert!(should_fetch_next_page(1));
    }

    #[test]
    fn test_should_fetch_next_page_short_page_continues() {
        // A short page is NOT the end: Artifactory returned 999 rows for a
        // limit(1000) first page with more rows behind it.
        assert!(should_fetch_next_page(999));
        assert!(should_fetch_next_page(42));
    }

    #[test]
    fn test_should_fetch_next_page_empty_terminates() {
        assert!(!should_fetch_next_page(0));
    }

    // -----------------------------------------------------------------------
    // should_transfer_artifacts (#2821 virtual-repo no-transfer gate)
    // -----------------------------------------------------------------------

    #[test]
    fn test_should_transfer_artifacts_virtual_is_skipped() {
        // A virtual (Nexus `group`) repo only aggregates its members and owns
        // no bytes; it must never have artifacts physically transferred into
        // it (issue #2821).
        assert!(!should_transfer_artifacts(RepositoryType::Virtual, true));
        assert!(!should_transfer_artifacts(RepositoryType::Virtual, false));
    }

    #[test]
    fn test_should_transfer_artifacts_remote_follows_include_cached_remote_7687() {
        // Local (hosted) destinations own their artifacts and must always be
        // transferred; a remote (proxy) one holds a cache.
        assert!(should_transfer_artifacts(RepositoryType::Local, true));
        assert!(should_transfer_artifacts(RepositoryType::Local, false));
        for source_type in ["REMOTE", "remote", "proxy"] {
            let repo_type = RepositoryType::from_artifactory(source_type).unwrap();
            assert!(should_transfer_artifacts(repo_type, true));
            assert!(!should_transfer_artifacts(repo_type, false));
        }
    }

    #[test]
    fn test_transfer_gate_excludes_only_virtual_from_processing() {
        // Mirror the enqueue decision in process_job: every resolved repo is
        // provisioned, but only non-virtual repos are pushed onto the
        // artifact-transfer worklist. A group-only job must yield an empty
        // worklist even though its virtual repo was provisioned (issue #2821).
        let resolved = [
            ("local-libs", RepositoryType::Local),
            ("remote-proxy", RepositoryType::Remote),
            ("group-all", RepositoryType::Virtual),
        ];

        let to_process: Vec<&str> = resolved
            .iter()
            .filter(|(_, ty)| should_transfer_artifacts(*ty, true))
            .map(|(key, _)| *key)
            .collect();

        assert_eq!(to_process, vec!["local-libs", "remote-proxy"]);
        assert!(!to_process.contains(&"group-all"));

        // A source with only a virtual (group) repo transfers nothing.
        let group_only = [("group-all", RepositoryType::Virtual)];
        let group_only_process: Vec<&str> = group_only
            .iter()
            .filter(|(_, ty)| should_transfer_artifacts(*ty, true))
            .map(|(key, _)| *key)
            .collect();
        assert!(group_only_process.is_empty());
    }

    #[test]
    fn test_max_artifact_pages_constant_is_safety_guard() {
        // Sanity check the safety guard is reasonable: with 1000 rows per
        // page, this allows enumerating up to 100M artifacts in a single
        // repository before bailing out.
        let min_pages = 10_000;
        assert!(MAX_ARTIFACT_PAGES >= min_pages);
    }

    #[test]
    fn test_default_batch_size_is_reasonable_for_aql() {
        // Default batch size should be large enough to avoid excessive
        // round trips but not so large it stresses the source API.
        let config = WorkerConfig::default();
        assert!(config.batch_size >= 100);
        assert!(config.batch_size <= 10_000);
    }

    #[test]
    fn test_should_skip_cache_only_artifact_docker() {
        // Docker/OCI cache paths with sha256__
        assert!(should_skip_cache_only_artifact(
            "",
            "docker-remote-cache",
            "anchore/grype/sha256__1a58983ca4abb6bd0b0ae9f171541ff67d8f6a15bfcc49203ab97f9d01d3294e/manifest.json"
        ));
        assert!(should_skip_cache_only_artifact(
            "",
            "oci-cache",
            "library/nginx/sha256__52e3/list.manifest.json"
        ));
    }

    #[test]
    fn test_helm_oci_cache_skip_uses_package_type_for_arbitrary_repository_names() {
        for package_type in ["helm_oci", "Helm_OCI", "docker", "oci", "oras"] {
            for repo_key in ["charts-remote-cache", "releases"] {
                for path in [
                    "team/chart/sha256__abc/manifest.json",
                    "team/chart/sha256__abc/list.manifest.json",
                ] {
                    assert!(should_skip_failed_cache_artifact(
                        "Artifact not found: cached manifest",
                        package_type,
                        repo_key,
                        path,
                    ));
                    for err in ["Connection refused", "HTTP 500", "HTTP 403"] {
                        assert!(!should_skip_failed_cache_artifact(
                            err,
                            package_type,
                            repo_key,
                            path,
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn test_helm_oci_cache_skip_preserves_payloads_tags_and_non_oci_formats() {
        for path in [
            "team/chart/sha256__abc",
            "team/chart/sha256__abc/blob",
            "team/chart/sha256__abc/config.json",
            "team/chart/1.0.0/manifest.json",
            "team/chart/1.0.0/list.manifest.json",
            "team/chart/chart-1.0.0.tgz",
        ] {
            assert!(!should_skip_failed_cache_artifact(
                "Artifact not found: chart payload",
                "helm_oci",
                "charts-remote-cache",
                path,
            ));
        }
        for package_type in ["helm", "generic", "maven", ""] {
            assert!(!should_skip_failed_cache_artifact(
                "Artifact not found: ordinary file",
                package_type,
                "charts-remote-cache",
                "team/chart/sha256__abc/manifest.json",
            ));
        }
    }

    #[test]
    fn test_should_skip_cache_only_artifact_pypi() {
        // PyPI cache HTML index files
        assert!(should_skip_cache_only_artifact(
            "",
            "pypi-remote-cache",
            ".pypi/invoke.html"
        ));
        assert!(should_skip_cache_only_artifact(
            "",
            "pypi-cache",
            ".pypi/ipaddress.html"
        ));
    }

    #[test]
    fn test_should_skip_cache_only_artifact_cargo() {
        // Cargo auto-generated registry-root config.json is skipped
        assert!(should_skip_cache_only_artifact(
            "",
            "cargo-remote-cache",
            "config.json"
        ));
        // Nested paths that happen to end with config.json are NOT registry
        // metadata and must be migrated normally (Round 1 fix).
        assert!(!should_skip_cache_only_artifact(
            "",
            "cargo-cache",
            "1/registry/config.json"
        ));
        // And a real crate tarball that happens to contain "config.json" as
        // its file name should still migrate.
        assert!(!should_skip_cache_only_artifact(
            "",
            "cargo-cache",
            "crates/foo/foo-1.0.0/config.json"
        ));
    }

    #[test]
    fn test_should_skip_cache_only_artifact_debian_metadata() {
        // Debian/Apt/Ubuntu repository metadata
        assert!(should_skip_cache_only_artifact(
            "",
            "debian-cache",
            "dists/focal/Release"
        ));
        assert!(should_skip_cache_only_artifact(
            "",
            "ubuntu-cache",
            "dists/jammy/InRelease"
        ));
        assert!(should_skip_cache_only_artifact(
            "",
            "apt-cache",
            "dists/bullseye/Packages.gz"
        ));
        assert!(should_skip_cache_only_artifact(
            "",
            "bazel-cache",
            "dists/Contents.gz"
        ));
    }

    #[test]
    fn test_should_skip_cache_only_artifact_allows_real_packages() {
        // Non-cache artifacts should not be skipped
        assert!(!should_skip_cache_only_artifact(
            "",
            "pypi-cache",
            "13/2c/5e079cefe955ae58e5a052fe037c850ce493eb7269dedeb960237e78fb0f/wheel-0.46.2-py3-none-any.whl"
        ));
        assert!(!should_skip_cache_only_artifact(
            "",
            "docker-cache",
            "library/nginx/sha256__52e3/layer.tar"
        ));
        assert!(!should_skip_cache_only_artifact(
            "",
            "cargo-cache",
            "requests/requests-2.28.0-py3-none-any.whl"
        ));
    }

    // -----------------------------------------------------------------------
    // migration_artifact_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_artifact_path_preserves_maven_family_paths() {
        let artifact_path = "com/depop/example/1.0.0/example-1.0.0.jar";

        for package_type in ["maven", "gradle", "sbt", "ivy"] {
            assert_eq!(
                migration_artifact_path(
                    package_type,
                    "example",
                    Some("1.0.0"),
                    "example-1.0.0.jar",
                    artifact_path
                ),
                artifact_path
            );
        }
    }

    #[test]
    fn test_migration_artifact_path_builds_canonical_non_maven_versioned_path() {
        assert_eq!(
            migration_artifact_path(
                "npm",
                "lodash",
                Some("4.17.21"),
                "lodash-4.17.21.tgz",
                "lodash/-/lodash-4.17.21.tgz"
            ),
            "lodash/4.17.21/lodash-4.17.21.tgz"
        );
    }

    /// #3654: the version-less fallback stores the source-relative path
    /// verbatim. It used to prepend the destination repository key, which is
    /// exactly the `applications/corp/1.0/app-1.0.tgz` the issue reports.
    #[test]
    fn test_migration_artifact_path_falls_back_without_version() {
        assert_eq!(
            migration_artifact_path(
                "generic",
                "artifact.bin",
                None,
                "artifact.bin",
                "nested/path/artifact.bin"
            ),
            "nested/path/artifact.bin"
        );
    }

    /// The issue's own example, for both format keys a Nexus raw repository
    /// can be imported under.
    #[test]
    fn test_migration_artifact_path_raw_moves_nexus_path_as_is() {
        for package_type in ["generic", "raw"] {
            assert_eq!(
                migration_artifact_path(
                    package_type,
                    "app-1.0.tgz",
                    None,
                    "app-1.0.tgz",
                    "corp/1.0/app-1.0.tgz"
                ),
                "corp/1.0/app-1.0.tgz",
                "{package_type}: a raw path must move as-is, with no repo prefix"
            );
        }
    }

    /// Every format that reaches the version-less fallback gets the same
    /// treatment — the prefix is not kept for any of them. `artifacts` is
    /// keyed `UNIQUE(repository_id, path)`, so one constant prefix on every
    /// version-less row in a repository separates nothing that was not
    /// already separate.
    #[test]
    fn test_migration_artifact_path_version_less_formats_all_move_as_is() {
        // (package_type, source path, filename) triples that
        // `parse_name_and_version` leaves without a version.
        let cases = [
            // `fallback()` formats: no per-format parser at all.
            ("generic", "corp/1.0/app-1.0.tgz", "app-1.0.tgz"),
            ("raw", "corp/1.0/app-1.0.tgz", "app-1.0.tgz"),
            // A `.deb` has a version since #4657; a source tarball does not.
            (
                "debian",
                "pool/main/n/nginx/nginx_1.0.orig.tar.gz",
                "nginx_1.0.orig.tar.gz",
            ),
            ("rpm", "packages/x86_64/pkg.rpm", "pkg.rpm"),
            ("cargo", "api/v1/crates/serde/1.0.0/download", "download"),
            // Per-format parsers that fall through without a version.
            ("helm", "charts/index.yaml", "index.yaml"),
            ("npm", "@scope/pkg/package.json", "package.json"),
            // `parse_from_path_segments` needs >= 3 segments to invent a
            // version, so these two stay version-less.
            ("pypi", "simple/index.html", "index.html"),
            ("go", "github.com/pkg/errors/@latest", "@latest"),
            ("nuget", "index.json", "index.json"),
        ];
        for (package_type, source_path, filename) in cases {
            let parsed = crate::services::artifact_metadata::parse_name_and_version(
                package_type,
                filename,
                source_path,
            );
            assert!(
                parsed.version.as_deref().unwrap_or("").is_empty(),
                "{package_type}: fixture must exercise the version-less branch"
            );
            assert_eq!(
                migration_artifact_path(
                    package_type,
                    &parsed.name,
                    parsed.version.as_deref(),
                    filename,
                    source_path
                ),
                source_path,
                "{package_type}: the version-less fallback must not prefix anything"
            );
        }
    }

    /// The duplicate check derives the destination path from the source path
    /// alone; it must agree with what the writer composes.
    #[test]
    fn test_migration_destination_path_agrees_with_writer() {
        // Version-less: destination == source, so the legacy repo-prefixed
        // row is NOT consulted by `check_artifact_duplicate`.
        assert_eq!(
            migration_destination_path("generic", "corp/1.0/app-1.0.tgz"),
            "corp/1.0/app-1.0.tgz"
        );
        // Maven keeps the group-prefixed source path, likewise.
        assert_eq!(
            migration_destination_path("maven", "org/ex/lib/1.0/lib-1.0.jar"),
            "org/ex/lib/1.0/lib-1.0.jar"
        );
        // Versioned: destination differs, so the legacy arm stays in play.
        assert_eq!(
            migration_destination_path("npm", "lodash/-/lodash-4.17.21.tgz"),
            "lodash/4.17.21/lodash-4.17.21.tgz"
        );
    }

    #[test]
    fn test_duplicate_lookup_path_matches_destination_6197() {
        assert_eq!(
            duplicate_lookup_path(
                "pypi",
                "packages/example-pkg/1.1.0/example-pkg-1.1.0.tar.gz",
                None,
            ),
            "example-pkg/1.1.0/example-pkg-1.1.0.tar.gz"
        );
        assert_eq!(
            duplicate_lookup_path("npm", "lodash/-/lodash-4.17.21.tgz", None),
            "lodash/4.17.21/lodash-4.17.21.tgz"
        );
        assert_eq!(
            duplicate_lookup_path("maven", "org/ex/lib/1.0/lib-1.0.jar", None),
            "org/ex/lib/1.0/lib-1.0.jar"
        );
    }

    /// #6532: a conda package keeps its `<subdir>/<file>` path, the layout
    /// the channel's `repodata.json` is built from, for the row and for the
    /// duplicate check alike
    #[test]
    fn test_conda_package_keeps_its_subdir_path_6532() {
        for package_type in ["conda", "conda_native"] {
            for source in [
                "noarch/tzdata-2024a-h0c530f3_0.conda",
                "linux-64/zlib-1.3.1-hb9d3cd8_2.tar.bz2",
            ] {
                let filename = source.rsplit('/').next().unwrap();
                let parsed = crate::services::artifact_metadata::parse_name_and_version(
                    package_type,
                    filename,
                    source,
                );
                assert!(parsed.version.is_some(), "{source} parses with a version");
                let identity = migration_artifact_identity(
                    package_type,
                    &OciRole::NotOci,
                    None,
                    &parsed,
                    filename,
                    source,
                    None,
                )
                .expect("a conda package produces a row");
                assert_eq!(identity.path, source, "{package_type}: row path");
                assert_eq!(
                    duplicate_lookup_path(package_type, source, None),
                    source,
                    "{package_type}: duplicate check path"
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // migration_artifact_identity
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_artifact_identity_manifest_matches_live_push_shape() {
        let identity = migration_artifact_identity(
            "docker",
            &OciRole::Manifest {
                image: "busybox".to_string(),
                reference: "1.31.1".to_string(),
            },
            Some("application/vnd.docker.distribution.manifest.v2+json"),
            &crate::services::artifact_metadata::parse_name_and_version(
                "docker",
                "1.31.1",
                "v2/busybox/manifests/1.31.1",
            ),
            "1.31.1",
            "v2/busybox/manifests/1.31.1",
            None,
        )
        .expect("manifest must produce an artifacts row");
        assert_eq!(identity.path, "v2/busybox/manifests/1.31.1");
        assert_eq!(identity.name, "busybox:1.31.1");
        assert_eq!(identity.version.as_deref(), Some("1.31.1"));
        assert_eq!(
            identity.content_type,
            "application/vnd.docker.distribution.manifest.v2+json"
        );
    }

    #[test]
    fn test_migration_artifact_identity_digest_referenced_manifest_uses_digest() {
        let hex = "a".repeat(64);
        let reference = format!("sha256:{hex}");
        let identity = migration_artifact_identity(
            "docker",
            &OciRole::Manifest {
                image: "app".to_string(),
                reference: reference.clone(),
            },
            Some("application/vnd.oci.image.manifest.v1+json"),
            &crate::services::artifact_metadata::parse_name_and_version(
                "docker",
                "manifest.json",
                &format!("v2/app/manifests/{reference}"),
            ),
            "manifest.json",
            &format!("v2/app/manifests/{reference}"),
            None,
        )
        .expect("digest-referenced child manifest must produce an artifacts row");
        assert_eq!(identity.path, format!("v2/app/manifests/{reference}"));
        assert_eq!(identity.name, format!("app:{reference}"));
        assert_eq!(identity.version.as_deref(), Some(reference.as_str()));
    }

    #[test]
    fn test_migration_artifact_identity_blob_produces_no_row() {
        let hex = "b".repeat(64);
        let identity = migration_artifact_identity(
            "docker",
            &OciRole::Blob {
                digest: format!("sha256:{hex}"),
            },
            None,
            &crate::services::artifact_metadata::parse_name_and_version(
                "docker",
                &format!("sha256:{hex}"),
                &format!("v2/app/blobs/sha256:{hex}"),
            ),
            &format!("sha256:{hex}"),
            &format!("v2/app/blobs/sha256:{hex}"),
            None,
        );
        assert!(
            identity.is_none(),
            "Docker/OCI blobs must not produce an artifacts row"
        );
    }

    #[test]
    fn test_migration_artifact_identity_not_oci_falls_back_to_generic() {
        let identity = migration_artifact_identity(
            "npm",
            &OciRole::NotOci,
            None,
            &crate::services::artifact_metadata::parse_name_and_version(
                "npm",
                "lodash-4.17.21.tgz",
                "lodash/-/lodash-4.17.21.tgz",
            ),
            "lodash-4.17.21.tgz",
            "lodash/-/lodash-4.17.21.tgz",
            None,
        )
        .expect("non-OCI artifact must produce an artifacts row");
        assert_eq!(identity.path, "lodash/4.17.21/lodash-4.17.21.tgz");
        assert_eq!(identity.name, "lodash");
        assert_eq!(identity.version.as_deref(), Some("4.17.21"));
        // Unchanged from before #3533: the importer keeps no MIME table of its
        // own (the publish paths and download handlers own the mapping).
        assert_eq!(identity.content_type, "application/octet-stream");
    }

    #[test]
    fn test_is_oci_package_type_covers_every_oci_handler_alias() {
        for pt in [
            "docker", "oci", "podman", "buildx", "oras", "wasm_oci", "helm_oci", "Docker",
        ] {
            assert!(is_oci_package_type(pt), "{pt} is served by the oci handler");
        }
        for pt in ["helm", "npm", "maven", "generic", "incus", ""] {
            assert!(!is_oci_package_type(pt), "{pt} is not an OCI format");
        }
    }

    #[test]
    fn test_bounded_manifest_media_type_falls_back_to_class_default_when_too_long() {
        use crate::api::handlers::oci_v2::ManifestClass;
        let docker = "application/vnd.docker.distribution.manifest.v2+json".to_string();
        assert_eq!(
            bounded_manifest_media_type(&ManifestClass::Image, docker.clone()),
            docker
        );
        let at_limit = format!(
            "application/{}",
            "x".repeat(MAX_STORED_CONTENT_TYPE_LEN - 12)
        );
        assert_eq!(at_limit.len(), MAX_STORED_CONTENT_TYPE_LEN);
        assert_eq!(
            bounded_manifest_media_type(&ManifestClass::Image, at_limit.clone()),
            at_limit
        );
        let too_long = format!("application/vnd.example.{}+json", "x".repeat(300));
        assert_eq!(
            bounded_manifest_media_type(&ManifestClass::Image, too_long.clone()),
            crate::formats::oci::media_types::OCI_MANIFEST
        );
        assert_eq!(
            bounded_manifest_media_type(&ManifestClass::Index, too_long),
            crate::formats::oci::media_types::OCI_INDEX
        );
    }

    #[test]
    fn test_legacy_migration_paths_cover_target_and_source_shapes() {
        let same = RepoKeys {
            source: "docker-hosted".into(),
            target: "docker-hosted".into(),
        };
        assert_eq!(
            legacy_migration_paths(&same, "hello/latest/manifest.json"),
            vec!["docker-hosted/hello/latest/manifest.json".to_string()]
        );
        let renamed = RepoKeys {
            source: "docker-src".into(),
            target: "docker-dst".into(),
        };
        assert_eq!(
            legacy_migration_paths(&renamed, "hello/latest/manifest.json"),
            vec![
                "docker-dst/hello/latest/manifest.json".to_string(),
                "docker-src/hello/latest/manifest.json".to_string(),
            ]
        );
    }

    // -----------------------------------------------------------------------
    // migration_artifact_size_bytes
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_artifact_size_bytes_manifest_uses_referenced_size() {
        // A Docker manifest body is a few hundred bytes of JSON, but the image
        // it references (config + layers) is far larger on disk. The recorded
        // size must be the referenced size, not the manifest body byte count.
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "config": { "size": 1_000, "digest": "sha256:config" },
            "layers": [
                { "size": 2_000_000, "digest": "sha256:layer1" },
                { "size": 5_000_000, "digest": "sha256:layer2" },
            ],
        });
        let body = serde_json::to_vec(&manifest).unwrap();
        assert!((body.len() as i64) < 7_001_000);
        let size = migration_artifact_size_bytes(
            &OciRole::Manifest {
                image: "alpine".to_string(),
                reference: "3.20.1".to_string(),
            },
            Some(&body),
            body.len() as i64,
        );
        assert_eq!(size, 7_001_000);
    }

    #[test]
    fn test_migration_artifact_size_bytes_non_manifest_uses_content_size() {
        // Blobs and non-OCI artifacts record the transferred byte count.
        let size = migration_artifact_size_bytes(
            &OciRole::Blob {
                digest: "sha256:deadbeef".to_string(),
            },
            None,
            42,
        );
        assert_eq!(size, 42);

        let size = migration_artifact_size_bytes(&OciRole::NotOci, Some(b"{}"), 7);
        assert_eq!(size, 7);
    }

    // -----------------------------------------------------------------------
    // has_unsafe_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_has_unsafe_path_rejects_traversal_and_absolute() {
        assert!(has_unsafe_path("../etc/passwd"));
        assert!(has_unsafe_path("com/example/../../secret/file.jar"));
        assert!(has_unsafe_path("/etc/passwd"));
        assert!(has_unsafe_path(".."));
    }

    #[test]
    fn test_has_unsafe_path_allows_normal_paths() {
        assert!(!has_unsafe_path(
            "com/example/artifact/1.0.0/artifact-1.0.0.jar"
        ));
        assert!(!has_unsafe_path("requests/1.0.0/requests-1.0.0.whl"));
        // A `..` substring inside a segment is not a traversal segment.
        assert!(!has_unsafe_path("my..pkg/1.0.0/my..pkg-1.0.0.tgz"));
    }

    // -----------------------------------------------------------------------
    // is_docker_manifest_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_docker_manifest_path_detects_single_arch_manifest() {
        assert!(is_docker_manifest_path(
            "library/nginx/sha256__abc123/manifest.json"
        ));
    }

    #[test]
    fn test_is_docker_manifest_path_detects_multi_arch_list_manifest() {
        assert!(is_docker_manifest_path(
            "library/nginx/sha256__abc123/list.manifest.json"
        ));
    }

    #[test]
    fn test_is_docker_manifest_path_rejects_layer_payload() {
        // sha256__ subdirectory but not a manifest filename
        assert!(!is_docker_manifest_path(
            "library/nginx/sha256__abc123/layer.tar"
        ));
    }

    #[test]
    fn test_is_docker_manifest_path_rejects_manifest_without_sha256_prefix() {
        // manifest.json filename but no sha256__ marker upstream
        assert!(!is_docker_manifest_path(
            "library/nginx/latest/manifest.json"
        ));
    }

    #[test]
    fn test_is_docker_manifest_path_rejects_empty_path() {
        assert!(!is_docker_manifest_path(""));
    }

    // -----------------------------------------------------------------------
    // should_skip_failed_cache_artifact + build_cache_skip_reason
    // -----------------------------------------------------------------------

    #[test]
    fn test_should_skip_failed_cache_artifact_matches_not_found_for_cache_metadata() {
        // Real-world error string from Artifactory client wrapping a 404
        let err = "Artifact not found: docker-remote-cache/library/nginx/sha256__abc/manifest.json";
        assert!(should_skip_failed_cache_artifact(
            err,
            "",
            "docker-remote-cache",
            "library/nginx/sha256__abc/manifest.json"
        ));
    }

    #[test]
    fn test_should_skip_failed_cache_artifact_rejects_not_found_for_real_payload() {
        // A 404 on an actual package payload is a real failure, not a cache skip
        let err = "Artifact not found: pypi-remote-cache/wheel-0.46.2-py3-none-any.whl";
        assert!(!should_skip_failed_cache_artifact(
            err,
            "",
            "pypi-remote-cache",
            "wheel-0.46.2-py3-none-any.whl"
        ));
    }

    #[test]
    fn test_should_skip_failed_cache_artifact_rejects_non_not_found_errors() {
        // Connection errors, 500s, etc. must surface as failures even on
        // cache-metadata paths so genuine outages stay visible.
        let err = "Connection refused while contacting source registry";
        assert!(!should_skip_failed_cache_artifact(
            err,
            "",
            "docker-remote-cache",
            "library/nginx/sha256__abc/manifest.json"
        ));
    }

    #[test]
    fn test_build_cache_skip_reason_preserves_underlying_error_message() {
        let reason = build_cache_skip_reason("Artifact not found: foo/bar.json");
        assert!(reason.starts_with("Artifact not found: foo/bar.json"));
        assert!(reason.contains("currently unavailable from source"));
        assert!(reason.contains("rerun migration"));
    }

    // -----------------------------------------------------------------------
    // should_skip_cache_only_artifact - additional branch coverage
    // -----------------------------------------------------------------------

    #[test]
    fn test_should_skip_cache_only_artifact_docker_rejects_non_manifest_filenames() {
        // Docker/OCI repo but path does not match the manifest filename
        // pattern: must not be skipped (it is a real blob/payload).
        assert!(!should_skip_cache_only_artifact(
            "",
            "docker-remote-cache",
            "library/nginx/sha256__abc/config.json"
        ));
        assert!(!should_skip_cache_only_artifact(
            "",
            "oci-remote-cache",
            "library/nginx/sha256__abc/blob.bin"
        ));
    }

    #[test]
    fn test_should_skip_cache_only_artifact_docker_rejects_manifest_without_sha256_marker() {
        // manifest.json filename but no sha256__ in the path: not a cache
        // manifest, must not be skipped.
        assert!(!should_skip_cache_only_artifact(
            "",
            "docker-remote-cache",
            "library/nginx/manifest.json"
        ));
    }

    #[test]
    fn test_should_skip_cache_only_artifact_pypi_rejects_non_html() {
        // PyPI repo but the path is not an .html index file
        assert!(!should_skip_cache_only_artifact(
            "",
            "pypi-remote-cache",
            ".pypi/wheel-0.46.2-py3-none-any.whl"
        ));
    }

    #[test]
    fn test_should_skip_cache_only_artifact_pypi_rejects_html_outside_pypi_prefix() {
        // .html file but not inside the `.pypi/` cache directory
        assert!(!should_skip_cache_only_artifact(
            "",
            "pypi-remote-cache",
            "docs/index.html"
        ));
    }

    #[test]
    fn test_should_skip_cache_only_artifact_cargo_rejects_non_config_files() {
        // Cargo repo but file is not config.json
        assert!(!should_skip_cache_only_artifact(
            "",
            "cargo-remote-cache",
            "1/r/registry.crate"
        ));
    }

    #[test]
    fn test_should_skip_cache_only_artifact_debian_metadata_requires_known_repo_family() {
        // Debian-style metadata filename but the repo key does not look like
        // a debian/apt/ubuntu/bazel repo: must not be skipped.
        assert!(!should_skip_cache_only_artifact(
            "",
            "generic-remote-cache",
            "dists/focal/Release"
        ));
        assert!(!should_skip_cache_only_artifact(
            "",
            "maven-remote-cache",
            "dists/focal/Packages.gz"
        ));
    }

    #[test]
    fn test_should_skip_cache_only_artifact_debian_metadata_covers_each_variant() {
        // Walk every debian-metadata file extension the helper recognises so
        // each branch of the `is_deb_metadata` chain is exercised.
        let variants = [
            "dists/focal/Release",
            "dists/focal/Release.gpg",
            "dists/focal/InRelease",
            "dists/focal/main/binary-amd64/Packages.gz",
            "dists/focal/main/binary-amd64/Packages.bz2",
            "dists/focal/main/binary-amd64/Packages.xz",
            "dists/focal/main/binary-amd64/Packages",
            "dists/focal/main/binary-amd64/Packages.dir",
            "dists/focal/Contents.gz",
            "dists/focal/Contents",
        ];
        for path in variants {
            assert!(
                should_skip_cache_only_artifact("", "debian-remote-cache", path),
                "expected debian metadata variant to be skippable: {path}"
            );
        }
    }

    #[test]
    fn test_should_skip_cache_only_artifact_unknown_repo_unknown_path_returns_false() {
        // Exercises the trailing `false` branch: no Docker/OCI, no PyPI,
        // no Cargo, no debian-family rule applies.
        assert!(!should_skip_cache_only_artifact(
            "",
            "maven-remote-cache",
            "com/example/lib/1.0/lib-1.0.jar"
        ));
    }

    #[test]
    fn test_should_skip_cache_only_artifact_is_repo_key_case_insensitive() {
        // The helper lowercases the repo key, so mixed-case keys still
        // route into the docker branch.
        assert!(should_skip_cache_only_artifact(
            "",
            "Docker-Remote-Cache",
            "library/nginx/sha256__abc/manifest.json"
        ));
    }

    // -----------------------------------------------------------------------
    // decide_duplicate_match - DB-free predicate extracted from
    // check_artifact_duplicate. Each branch of the digest-fallback table is
    // exercised so the helper has direct coverage instead of being reached
    // only through the integration path.
    // -----------------------------------------------------------------------

    fn checksums(sha256: Option<&str>, sha1: Option<&str>) -> ExpectedChecksums {
        ExpectedChecksums {
            sha256: sha256.map(String::from),
            sha1: sha1.map(String::from),
        }
    }

    #[test]
    fn test_decide_duplicate_match_overwrite_always_reprocesses() {
        // Overwrite ignores any digest agreement and always returns false so
        // the caller re-uploads the artifact.
        assert!(!decide_duplicate_match(
            &checksums(Some("abc"), Some("def")),
            "abc",
            Some("def"),
            ConflictResolution::Overwrite,
        ));
    }

    #[test]
    fn test_decide_duplicate_match_rename_always_reprocesses() {
        // Rename currently maps to overwrite semantics in migration.
        assert!(!decide_duplicate_match(
            &checksums(Some("abc"), None),
            "abc",
            None,
            ConflictResolution::Rename,
        ));
    }

    #[test]
    fn test_decide_duplicate_match_skip_sha256_exact_match() {
        // Strongest digest available and stored: must agree exactly.
        assert!(decide_duplicate_match(
            &checksums(Some("abc"), None),
            "abc",
            None,
            ConflictResolution::Skip,
        ));
    }

    #[test]
    fn test_decide_duplicate_match_skip_sha256_mismatch_reprocesses() {
        // sha256 declared but the stored row differs: not a duplicate.
        assert!(!decide_duplicate_match(
            &checksums(Some("abc"), Some("ignored")),
            "xyz",
            Some("ignored"),
            ConflictResolution::Skip,
        ));
    }

    #[test]
    fn test_decide_duplicate_match_skip_sha1_match_when_no_sha256() {
        // Source declares only sha1: must compare against stored sha1.
        assert!(decide_duplicate_match(
            &checksums(None, Some("def")),
            "irrelevant-stored-sha256",
            Some("def"),
            ConflictResolution::Skip,
        ));
    }

    #[test]
    fn test_decide_duplicate_match_skip_sha1_mismatch_reprocesses() {
        // sha1 declared but stored sha1 differs: not a duplicate.
        assert!(!decide_duplicate_match(
            &checksums(None, Some("def")),
            "stored-sha256",
            Some("other-sha1"),
            ConflictResolution::Skip,
        ));
    }

    #[test]
    fn test_decide_duplicate_match_skip_sha1_legacy_row_without_stored_sha1() {
        // Source declares sha1 but legacy row predates sha1 storage. To
        // avoid endless remigration loops we treat the path collision as a
        // duplicate.
        assert!(decide_duplicate_match(
            &checksums(None, Some("def")),
            "stored-sha256",
            None,
            ConflictResolution::Skip,
        ));
    }

    #[test]
    fn test_decide_duplicate_match_skip_no_digests_treats_as_duplicate() {
        // Neither digest declared: by-path duplicate.
        assert!(decide_duplicate_match(
            &checksums(None, None),
            "stored-sha256",
            Some("stored-sha1"),
            ConflictResolution::Skip,
        ));
    }

    // -----------------------------------------------------------------------
    // migration_artifact_path - pure path-shape helper. Migration must write
    // the same `<name>/<version>/<filename>` shape AK's publish handlers use,
    // and otherwise the source-relative path verbatim (#3654), so download
    // lookups find the migrated rows. These exercise the non-maven
    // (name/version) and fallback branches.
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_artifact_path_uses_name_version_filename_when_parsed() {
        // Happy path: a parseable filename (e.g. npm tarball) yields the
        // canonical `<name>/<version>/<filename>` shape that AK's publish
        // handlers already use.
        let path = migration_artifact_path(
            "npm",
            "lodash",
            Some("4.17.21"),
            "lodash-4.17.21.tgz",
            "lodash/-/lodash-4.17.21.tgz",
        );
        assert_eq!(path, "lodash/4.17.21/lodash-4.17.21.tgz");
    }

    #[test]
    fn test_migration_artifact_path_falls_back_when_version_missing() {
        // No version recovered (unknown format / unparseable filename):
        // the source-relative path, verbatim (#3654).
        let path = migration_artifact_path(
            "generic",
            "raw-blob",
            None,
            "blob.bin",
            "some/deep/path/blob.bin",
        );
        assert_eq!(path, "some/deep/path/blob.bin");
    }

    #[test]
    fn test_migration_artifact_path_falls_back_when_version_is_empty() {
        // Defensive: empty-string version must also trigger the fallback so
        // we never write `<name>//<filename>` to the artifacts table.
        let path = migration_artifact_path(
            "generic",
            "weird-pkg",
            Some(""),
            "weird-pkg.tar",
            "weird-pkg.tar",
        );
        assert_eq!(path, "weird-pkg.tar");
    }

    #[test]
    fn test_migration_artifact_path_preserves_filename_independent_of_source_layout() {
        // The canonical shape ignores the source-side layout entirely once a
        // version was recovered. A PyPI wheel migrated from a deeply nested
        // hash-prefixed cache path still lands under <name>/<version>/<file>.
        let path = migration_artifact_path(
            "pypi",
            "wheel",
            Some("0.46.2"),
            "wheel-0.46.2-py3-none-any.whl",
            "13/2c/5e07/wheel-0.46.2-py3-none-any.whl",
        );
        assert_eq!(path, "wheel/0.46.2/wheel-0.46.2-py3-none-any.whl");
    }

    #[test]
    fn test_migration_artifact_path_maven_uses_group_prefixed_source_path() {
        // Maven-family formats keep the full group-prefixed source path
        // verbatim (clients resolve `com/example/.../file.jar` directly).
        let path = migration_artifact_path(
            "maven",
            "commons-lang3",
            Some("3.12.0"),
            "commons-lang3-3.12.0.jar",
            "org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.jar",
        );
        assert_eq!(
            path,
            "org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.jar"
        );
    }

    #[test]
    fn test_worker_config_custom() {
        let config = WorkerConfig {
            concurrency: 8,
            throttle_delay_ms: 0,
            max_retries: 5,
            batch_size: 500,
            verify_checksums: false,
            dry_run: true,
            import_source_timestamps: true,
            staging_path: "/var/lib/artifact-keeper/artifacts".to_string(),
        };
        assert_eq!(config.concurrency, 8);
        assert_eq!(config.throttle_delay_ms, 0);
        assert_eq!(config.max_retries, 5);
        assert_eq!(config.batch_size, 500);
        assert!(!config.verify_checksums);
        assert!(config.dry_run);
        assert_eq!(config.staging_path, "/var/lib/artifact-keeper/artifacts");
    }

    #[test]
    fn test_worker_config_default_staging_path_is_empty() {
        // Default leaves staging_path empty so the helper falls back to the
        // OS temp dir, preserving the historical NamedTempFile::new() behavior
        // for tests and non-HTTP callers.
        let config = WorkerConfig::default();
        assert!(config.staging_path.is_empty());
    }

    #[tokio::test]
    async fn test_resolve_staging_dir_empty_falls_back_to_os_temp() {
        // Empty staging_path => OS temp dir, never an error.
        let resolved = resolve_migration_staging_dir("").await.unwrap();
        assert_eq!(resolved, std::env::temp_dir());
    }

    #[tokio::test]
    async fn test_resolve_staging_dir_uses_configured_base_not_tmp() {
        // A configured base (simulating STORAGE_PATH) is returned verbatim and
        // is NOT the OS temp dir — this is the core invariant of #1608.
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("staging-base");
        let base_str = base.to_str().unwrap();

        let resolved = resolve_migration_staging_dir(base_str).await.unwrap();

        assert_eq!(resolved, base);
        assert_ne!(
            resolved,
            std::env::temp_dir(),
            "spill base must be the configured STORAGE_PATH-backed dir, not /tmp"
        );
        assert!(resolved.starts_with(tmp.path()));
    }

    #[tokio::test]
    async fn test_resolve_staging_dir_errors_when_base_uncreatable() {
        // If a path component is a regular file, create_dir_all fails and the
        // resolver must surface a StorageError rather than silently falling
        // back to /tmp (which would reintroduce the eviction bug).
        let tmp = tempfile::tempdir().unwrap();
        let file_path = tmp.path().join("a-file");
        std::fs::write(&file_path, b"not a dir").unwrap();
        // Treat the file as if it were a directory parent.
        let bad_base = file_path.join("staging");

        let err = resolve_migration_staging_dir(bad_base.to_str().unwrap())
            .await
            .unwrap_err();

        match err {
            MigrationError::StorageError(msg) => {
                assert!(
                    msg.contains("Failed to create migration staging dir"),
                    "unexpected message: {msg}"
                );
            }
            other => panic!("expected StorageError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_resolve_staging_dir_creates_missing_dir() {
        // The resolver must create the base if it does not yet exist, so the
        // subsequent NamedTempFile::new_in succeeds on a fresh volume.
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("nested").join("does-not-exist-yet");
        assert!(!base.exists());

        let resolved = resolve_migration_staging_dir(base.to_str().unwrap())
            .await
            .unwrap();

        assert!(resolved.is_dir(), "resolver must create the staging dir");
        // And a NamedTempFile can actually be created under it.
        let f = tempfile::NamedTempFile::new_in(&resolved).unwrap();
        assert!(f.path().starts_with(&base));
    }

    #[test]
    fn test_worker_config_clone() {
        let config = WorkerConfig::default();
        let cloned = config.clone();
        assert_eq!(config.concurrency, cloned.concurrency);
        assert_eq!(config.throttle_delay_ms, cloned.throttle_delay_ms);
        assert_eq!(config.max_retries, cloned.max_retries);
        assert_eq!(config.batch_size, cloned.batch_size);
        assert_eq!(config.verify_checksums, cloned.verify_checksums);
        assert_eq!(config.dry_run, cloned.dry_run);
    }

    #[test]
    fn test_worker_config_debug() {
        let config = WorkerConfig::default();
        let debug_str = format!("{:?}", config);
        assert!(debug_str.contains("WorkerConfig"));
        assert!(debug_str.contains("concurrency"));
    }

    // -----------------------------------------------------------------------
    // ConflictResolution - exhaustive from_str
    // -----------------------------------------------------------------------

    #[test]
    fn test_conflict_resolution_from_str_skip() {
        assert_eq!(
            ConflictResolution::from_str("skip"),
            ConflictResolution::Skip
        );
        assert_eq!(
            ConflictResolution::from_str("SKIP"),
            ConflictResolution::Skip
        );
        assert_eq!(
            ConflictResolution::from_str("Skip"),
            ConflictResolution::Skip
        );
    }

    #[test]
    fn test_conflict_resolution_from_str_overwrite() {
        assert_eq!(
            ConflictResolution::from_str("overwrite"),
            ConflictResolution::Overwrite
        );
        assert_eq!(
            ConflictResolution::from_str("OVERWRITE"),
            ConflictResolution::Overwrite
        );
        assert_eq!(
            ConflictResolution::from_str("Overwrite"),
            ConflictResolution::Overwrite
        );
    }

    #[test]
    fn test_conflict_resolution_from_str_rename() {
        assert_eq!(
            ConflictResolution::from_str("rename"),
            ConflictResolution::Rename
        );
        assert_eq!(
            ConflictResolution::from_str("RENAME"),
            ConflictResolution::Rename
        );
        assert_eq!(
            ConflictResolution::from_str("Rename"),
            ConflictResolution::Rename
        );
    }

    #[test]
    fn test_conflict_resolution_from_str_defaults_to_skip() {
        assert_eq!(
            ConflictResolution::from_str("unknown"),
            ConflictResolution::Skip
        );
        assert_eq!(ConflictResolution::from_str(""), ConflictResolution::Skip);
        assert_eq!(
            ConflictResolution::from_str("merge"),
            ConflictResolution::Skip
        );
        assert_eq!(
            ConflictResolution::from_str("delete"),
            ConflictResolution::Skip
        );
    }

    #[test]
    fn test_conflict_resolution_eq() {
        assert_eq!(ConflictResolution::Skip, ConflictResolution::Skip);
        assert_eq!(ConflictResolution::Overwrite, ConflictResolution::Overwrite);
        assert_eq!(ConflictResolution::Rename, ConflictResolution::Rename);
        assert_ne!(ConflictResolution::Skip, ConflictResolution::Overwrite);
        assert_ne!(ConflictResolution::Skip, ConflictResolution::Rename);
        assert_ne!(ConflictResolution::Overwrite, ConflictResolution::Rename);
    }

    #[test]
    fn test_conflict_resolution_copy() {
        let cr = ConflictResolution::Overwrite;
        let copied = cr; // Copy
        assert_eq!(cr, copied);
    }

    #[test]
    fn test_conflict_resolution_debug() {
        let cr = ConflictResolution::Skip;
        let debug_str = format!("{:?}", cr);
        assert_eq!(debug_str, "Skip");
    }

    // -----------------------------------------------------------------------
    // ProgressUpdate construction and fields
    // -----------------------------------------------------------------------

    #[test]
    fn test_progress_update_construction() {
        let job_id = Uuid::new_v4();
        let update = ProgressUpdate {
            job_id,
            completed: 10,
            failed: 2,
            skipped: 3,
            transferred_bytes: 1024 * 1024,
            current_item: Some("libs-release/com/example/lib.jar".to_string()),
            status: MigrationJobStatus::Running,
        };
        assert_eq!(update.job_id, job_id);
        assert_eq!(update.completed, 10);
        assert_eq!(update.failed, 2);
        assert_eq!(update.skipped, 3);
        assert_eq!(update.transferred_bytes, 1024 * 1024);
        assert!(update.current_item.is_some());
    }

    #[test]
    fn test_progress_update_no_current_item() {
        let update = ProgressUpdate {
            job_id: Uuid::new_v4(),
            completed: 100,
            failed: 0,
            skipped: 5,
            transferred_bytes: 10_000_000,
            current_item: None,
            status: MigrationJobStatus::Completed,
        };
        assert!(update.current_item.is_none());
    }

    #[test]
    fn test_progress_update_clone() {
        let update = ProgressUpdate {
            job_id: Uuid::new_v4(),
            completed: 5,
            failed: 1,
            skipped: 0,
            transferred_bytes: 500,
            current_item: Some("test.jar".to_string()),
            status: MigrationJobStatus::Running,
        };
        let cloned = update.clone();
        assert_eq!(update.job_id, cloned.job_id);
        assert_eq!(update.completed, cloned.completed);
        assert_eq!(update.current_item, cloned.current_item);
    }

    #[test]
    fn test_progress_update_debug() {
        let update = ProgressUpdate {
            job_id: Uuid::new_v4(),
            completed: 0,
            failed: 0,
            skipped: 0,
            transferred_bytes: 0,
            current_item: None,
            status: MigrationJobStatus::Running,
        };
        let debug_str = format!("{:?}", update);
        assert!(debug_str.contains("ProgressUpdate"));
    }

    // -----------------------------------------------------------------------
    // TransferResult construction
    // -----------------------------------------------------------------------

    #[test]
    fn test_transfer_result_construction() {
        let result = TransferResult {
            target_path: "libs-release/com/example/lib.jar".to_string(),
            calculated_checksum: Some("abc123def456".to_string()),
            calculated_sha256: Some("abc123def456".to_string()),
            calculated_sha1: Some("abc1".to_string()),
            metadata: Some(std::collections::HashMap::from([(
                "key".to_string(),
                vec!["value1".to_string(), "value2".to_string()],
            )])),
        };
        assert_eq!(result.target_path, "libs-release/com/example/lib.jar");
        assert!(result.calculated_checksum.is_some());
        assert!(result.calculated_sha256.is_some());
        assert!(result.calculated_sha1.is_some());
        assert!(result.metadata.is_some());
    }

    #[test]
    fn test_transfer_result_no_metadata() {
        let result = TransferResult {
            target_path: "repo/file.bin".to_string(),
            ..TransferResult::default()
        };
        assert!(result.calculated_checksum.is_none());
        assert!(result.calculated_sha256.is_none());
        assert!(result.calculated_sha1.is_none());
        assert!(result.metadata.is_none());
    }

    // -----------------------------------------------------------------------
    // MigrationJobStatus usage in progress updates
    // -----------------------------------------------------------------------

    #[test]
    fn test_progress_update_various_statuses() {
        let statuses = [
            MigrationJobStatus::Running,
            MigrationJobStatus::Completed,
            MigrationJobStatus::Failed,
            MigrationJobStatus::Cancelled,
        ];
        for status in &statuses {
            let update = ProgressUpdate {
                job_id: Uuid::new_v4(),
                completed: 0,
                failed: 0,
                skipped: 0,
                transferred_bytes: 0,
                current_item: None,
                status: *status,
            };
            let _ = format!("{:?}", update);
        }
    }

    // -----------------------------------------------------------------------
    // determine_final_status
    // -----------------------------------------------------------------------

    #[test]
    fn test_determine_final_status_all_completed() {
        let status = determine_final_status(0, 50);
        assert_eq!(status, MigrationJobStatus::Completed);
    }

    #[test]
    fn test_determine_final_status_all_failed() {
        let status = determine_final_status(10, 0);
        assert_eq!(status, MigrationJobStatus::Failed);
    }

    #[test]
    fn test_determine_final_status_mixed() {
        // Partial failure must surface as CompletedWithErrors, not a clean
        // Completed (#2457): the OP's hollow import reported "completed".
        let status = determine_final_status(3, 7);
        assert_eq!(status, MigrationJobStatus::CompletedWithErrors);
    }

    #[test]
    fn test_determine_final_status_no_items() {
        let status = determine_final_status(0, 0);
        assert_eq!(status, MigrationJobStatus::Completed);
    }

    #[test]
    fn test_determine_final_status_one_failure_one_success() {
        let status = determine_final_status(1, 1);
        assert_eq!(status, MigrationJobStatus::CompletedWithErrors);
    }

    #[test]
    fn test_determine_final_status_single_failure() {
        let status = determine_final_status(1, 0);
        assert_eq!(status, MigrationJobStatus::Failed);
    }

    #[test]
    fn test_determine_final_status_large_counts() {
        assert_eq!(
            determine_final_status(0, 100_000),
            MigrationJobStatus::Completed
        );
        assert_eq!(
            determine_final_status(100_000, 0),
            MigrationJobStatus::Failed
        );
        assert_eq!(
            determine_final_status(50_000, 50_000),
            MigrationJobStatus::CompletedWithErrors
        );
    }

    // -----------------------------------------------------------------------
    // verify_checksums_match
    // -----------------------------------------------------------------------

    #[test]
    fn test_verify_checksums_match_disabled() {
        let expected = Some("abc123".to_string());
        let actual = Some("different".to_string());
        assert!(verify_checksums_match(false, &expected, &actual));
    }

    #[test]
    fn test_verify_checksums_match_both_present_equal() {
        let expected = Some("abc123".to_string());
        let actual = Some("abc123".to_string());
        assert!(verify_checksums_match(true, &expected, &actual));
    }

    #[test]
    fn test_verify_checksums_match_both_present_different() {
        let expected = Some("abc123".to_string());
        let actual = Some("def456".to_string());
        assert!(!verify_checksums_match(true, &expected, &actual));
    }

    #[test]
    fn test_verify_checksums_match_expected_none() {
        let actual = Some("abc123".to_string());
        assert!(verify_checksums_match(true, &None, &actual));
    }

    #[test]
    fn test_verify_checksums_match_actual_none() {
        let expected = Some("abc123".to_string());
        assert!(verify_checksums_match(true, &expected, &None));
    }

    #[test]
    fn test_verify_checksums_match_both_none() {
        assert!(verify_checksums_match(true, &None, &None));
    }

    #[test]
    fn test_verify_checksums_match_disabled_both_none() {
        assert!(verify_checksums_match(false, &None, &None));
    }

    #[test]
    fn test_verify_checksums_match_empty_strings() {
        let expected = Some(String::new());
        let actual = Some(String::new());
        assert!(verify_checksums_match(true, &expected, &actual));
    }

    #[test]
    fn test_verify_checksums_match_case_insensitive() {
        // Updated behavior (issue #856): some registries return digests in
        // uppercase hex, so the single-digest helper now performs a
        // case-insensitive comparison to stay in sync with
        // `verify_expected_checksums`.
        let expected = Some("ABC123".to_string());
        let actual = Some("abc123".to_string());
        assert!(verify_checksums_match(true, &expected, &actual));
    }

    // -----------------------------------------------------------------------
    // build_artifact_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_artifact_path_root() {
        assert_eq!(build_artifact_path(".", "lib.jar"), "lib.jar");
    }

    #[test]
    fn test_build_artifact_path_nested() {
        assert_eq!(
            build_artifact_path("com/example", "lib.jar"),
            "com/example/lib.jar"
        );
    }

    #[test]
    fn test_build_artifact_path_single_directory() {
        assert_eq!(
            build_artifact_path("libs", "artifact.tar.gz"),
            "libs/artifact.tar.gz"
        );
    }

    #[test]
    fn test_build_artifact_path_deep_nesting() {
        assert_eq!(
            build_artifact_path(
                "org/apache/maven/plugins",
                "maven-compiler-plugin-3.11.0.jar"
            ),
            "org/apache/maven/plugins/maven-compiler-plugin-3.11.0.jar"
        );
    }

    #[test]
    fn test_build_artifact_path_empty_name_at_root() {
        assert_eq!(build_artifact_path(".", ""), "");
    }

    #[test]
    fn test_build_artifact_path_empty_path() {
        assert_eq!(build_artifact_path("", "file.jar"), "/file.jar");
    }

    // -----------------------------------------------------------------------
    // build_source_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_source_path_simple() {
        assert_eq!(
            build_source_path("libs-release", "com/example/lib.jar"),
            "libs-release/com/example/lib.jar"
        );
    }

    #[test]
    fn test_build_source_path_root_artifact() {
        assert_eq!(build_source_path("my-repo", "file.bin"), "my-repo/file.bin");
    }

    #[test]
    fn test_build_source_path_empty_repo() {
        assert_eq!(build_source_path("", "file.jar"), "/file.jar");
    }

    #[test]
    fn test_build_source_path_empty_artifact() {
        assert_eq!(build_source_path("repo", ""), "repo/");
    }

    // -----------------------------------------------------------------------
    // extract_name_from_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_name_from_path_nested() {
        assert_eq!(
            extract_name_from_path("com/example/lib-1.0.jar"),
            "lib-1.0.jar"
        );
    }

    #[test]
    fn test_extract_name_from_path_root_file() {
        assert_eq!(extract_name_from_path("file.jar"), "file.jar");
    }

    #[test]
    fn test_extract_name_from_path_deep() {
        assert_eq!(
            extract_name_from_path("org/apache/maven/plugins/maven-compiler-plugin-3.11.0.jar"),
            "maven-compiler-plugin-3.11.0.jar"
        );
    }

    #[test]
    fn test_extract_name_from_path_empty() {
        assert_eq!(extract_name_from_path(""), "");
    }

    #[test]
    fn test_extract_name_from_path_trailing_slash() {
        assert_eq!(extract_name_from_path("com/example/"), "");
    }

    #[test]
    fn test_extract_name_from_path_no_extension() {
        assert_eq!(extract_name_from_path("dir/LICENSE"), "LICENSE");
    }

    #[test]
    fn test_extract_name_from_path_dots_in_name() {
        assert_eq!(
            extract_name_from_path("repo/artifact-1.2.3-SNAPSHOT.jar"),
            "artifact-1.2.3-SNAPSHOT.jar"
        );
    }

    // -----------------------------------------------------------------------
    // Integration of helpers: artifact path -> source path -> name extraction
    // -----------------------------------------------------------------------

    #[test]
    fn test_full_path_pipeline_root_artifact() {
        let artifact_path = build_artifact_path(".", "my-library.jar");
        let source_path = build_source_path("libs-release", &artifact_path);
        let name = extract_name_from_path(&artifact_path);

        assert_eq!(artifact_path, "my-library.jar");
        assert_eq!(source_path, "libs-release/my-library.jar");
        assert_eq!(name, "my-library.jar");
    }

    #[test]
    fn test_full_path_pipeline_nested_artifact() {
        let artifact_path = build_artifact_path("com/example/1.0", "example-1.0.pom");
        let source_path = build_source_path("maven-central", &artifact_path);
        let name = extract_name_from_path(&artifact_path);

        assert_eq!(artifact_path, "com/example/1.0/example-1.0.pom");
        assert_eq!(source_path, "maven-central/com/example/1.0/example-1.0.pom");
        assert_eq!(name, "example-1.0.pom");
    }

    // -----------------------------------------------------------------------
    // TransferResult with metadata map
    // -----------------------------------------------------------------------

    #[test]
    fn test_transfer_result_metadata_multiple_keys() {
        let mut metadata = std::collections::HashMap::new();
        metadata.insert("build.name".to_string(), vec!["my-build".to_string()]);
        metadata.insert(
            "build.number".to_string(),
            vec!["42".to_string(), "43".to_string()],
        );

        let result = TransferResult {
            target_path: "repo/artifact.jar".to_string(),
            calculated_checksum: Some("deadbeef".to_string()),
            calculated_sha256: Some("deadbeef".to_string()),
            calculated_sha1: None,
            metadata: Some(metadata),
        };

        let meta = result.metadata.as_ref().unwrap();
        assert_eq!(meta.len(), 2);
        assert_eq!(meta["build.name"], vec!["my-build".to_string()]);
        assert_eq!(meta["build.number"].len(), 2);
    }

    #[test]
    fn test_transfer_result_empty_metadata() {
        let result = TransferResult {
            target_path: "repo/file.bin".to_string(),
            metadata: Some(std::collections::HashMap::new()),
            ..TransferResult::default()
        };
        assert!(result.metadata.as_ref().unwrap().is_empty());
    }

    // -----------------------------------------------------------------------
    // ProgressUpdate - edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_progress_update_zero_bytes() {
        let update = ProgressUpdate {
            job_id: Uuid::new_v4(),
            completed: 50,
            failed: 0,
            skipped: 0,
            transferred_bytes: 0,
            current_item: None,
            status: MigrationJobStatus::Running,
        };
        assert_eq!(update.transferred_bytes, 0);
        assert_eq!(update.completed, 50);
    }

    #[test]
    fn test_progress_update_large_transfer() {
        let update = ProgressUpdate {
            job_id: Uuid::new_v4(),
            completed: 10_000,
            failed: 100,
            skipped: 500,
            transferred_bytes: 1_000_000_000_000, // 1 TB
            current_item: Some("large-artifact.tar.gz".to_string()),
            status: MigrationJobStatus::Running,
        };
        assert_eq!(update.transferred_bytes, 1_000_000_000_000);
        assert_eq!(update.completed, 10_000);
    }

    #[test]
    fn test_progress_update_failed_status() {
        let update = ProgressUpdate {
            job_id: Uuid::new_v4(),
            completed: 0,
            failed: 50,
            skipped: 0,
            transferred_bytes: 0,
            current_item: None,
            status: MigrationJobStatus::Failed,
        };
        assert_eq!(update.failed, 50);
        assert_eq!(update.completed, 0);
    }

    // -----------------------------------------------------------------------
    // ConflictResolution - mixed case and whitespace-adjacent
    // -----------------------------------------------------------------------

    #[test]
    fn test_conflict_resolution_from_str_mixed_case() {
        assert_eq!(
            ConflictResolution::from_str("oVeRwRiTe"),
            ConflictResolution::Overwrite
        );
        assert_eq!(
            ConflictResolution::from_str("rEnAmE"),
            ConflictResolution::Rename
        );
    }

    #[test]
    fn test_conflict_resolution_from_str_whitespace_not_trimmed() {
        assert_eq!(
            ConflictResolution::from_str(" skip "),
            ConflictResolution::Skip
        );
        assert_eq!(
            ConflictResolution::from_str(" overwrite"),
            ConflictResolution::Skip
        );
    }

    // -----------------------------------------------------------------------
    // WorkerConfig - boundary values
    // -----------------------------------------------------------------------

    #[test]
    fn test_worker_config_zero_concurrency() {
        let config = WorkerConfig {
            concurrency: 0,
            ..WorkerConfig::default()
        };
        assert_eq!(config.concurrency, 0);
    }

    #[test]
    fn test_worker_config_max_retries_zero() {
        let config = WorkerConfig {
            max_retries: 0,
            ..WorkerConfig::default()
        };
        assert_eq!(config.max_retries, 0);
    }

    #[test]
    fn test_worker_config_large_batch_size() {
        let config = WorkerConfig {
            batch_size: i64::MAX,
            ..WorkerConfig::default()
        };
        assert_eq!(config.batch_size, i64::MAX);
    }

    // -----------------------------------------------------------------------
    // compute_dual_checksums (issue #856)
    // -----------------------------------------------------------------------

    #[test]
    fn test_compute_dual_checksums_empty_payload() {
        // Known reference values for the empty string.
        let (sha256, sha1) = compute_dual_checksums(b"");
        assert_eq!(
            sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn test_compute_dual_checksums_known_payload() {
        // Known reference values for the ASCII string "abc".
        let (sha256, sha1) = compute_dual_checksums(b"abc");
        assert_eq!(
            sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn test_compute_dual_checksums_digest_lengths() {
        // Guard against algorithm swaps: sha256 hex is 64 chars, sha1 is 40.
        let (sha256, sha1) = compute_dual_checksums(b"the quick brown fox");
        assert_eq!(sha256.len(), 64);
        assert_eq!(sha1.len(), 40);
    }

    // -----------------------------------------------------------------------
    // verify_expected_checksums (issue #856)
    // -----------------------------------------------------------------------

    #[test]
    fn test_verify_expected_checksums_disabled_skips_everything() {
        // When verification is disabled the function must never report a
        // mismatch, even if the advertised and computed digests differ.
        let expected = ExpectedChecksums {
            sha256: Some("deadbeef".into()),
            sha1: Some("feedface".into()),
        };
        assert!(verify_expected_checksums(false, &expected, Some("00"), Some("00")).is_none());
    }

    #[test]
    fn test_verify_expected_checksums_no_expected_values() {
        // With nothing advertised there's nothing to verify against.
        let expected = ExpectedChecksums::default();
        assert!(verify_expected_checksums(true, &expected, Some("abc"), Some("def")).is_none());
    }

    #[test]
    fn test_verify_expected_checksums_sha256_match() {
        let (sha256, sha1) = compute_dual_checksums(b"hello world");
        let expected = ExpectedChecksums {
            sha256: Some(sha256.clone()),
            sha1: None,
        };
        assert!(verify_expected_checksums(true, &expected, Some(&sha256), Some(&sha1)).is_none());
    }

    #[test]
    fn test_verify_expected_checksums_sha1_only_match() {
        // Regression test for issue #856: when the source (e.g. Nexus) only
        // advertises sha1, verification must compare sha1 to sha1. Before
        // the fix the worker always computed sha256 locally and compared it
        // against the advertised sha1, guaranteeing a false mismatch.
        let (_sha256, sha1) = compute_dual_checksums(b"hello world");
        let expected = ExpectedChecksums {
            sha256: None,
            sha1: Some(sha1.clone()),
        };
        let result = verify_expected_checksums(
            true,
            &expected,
            Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            Some(&sha1),
        );
        assert!(
            result.is_none(),
            "sha1-only match should pass, got: {:?}",
            result
        );
    }

    #[test]
    fn test_verify_expected_checksums_sha1_only_mismatch_reports_sha1_not_sha256() {
        // The reporter's log showed "expected <sha1>, got <sha256>". After
        // the fix, a genuine sha1 mismatch must report algorithms that
        // actually disagreed, and sha256 must never be compared against an
        // advertised sha1.
        let expected = ExpectedChecksums {
            sha256: None,
            sha1: Some("0692b094dbd155ac5885d8369b32d4cb8dadf74d".into()),
        };
        let (actual_sha256, actual_sha1) = compute_dual_checksums(b"corrupted");
        let result =
            verify_expected_checksums(true, &expected, Some(&actual_sha256), Some(&actual_sha1));
        let message = result.expect("expected a mismatch");
        assert!(
            message.contains("sha1"),
            "expected sha1 mismatch message, got: {}",
            message
        );
        assert!(
            !message.contains("sha256"),
            "sha1-only expectation should not mention sha256, got: {}",
            message
        );
    }

    #[test]
    fn test_verify_expected_checksums_both_advertised_both_match() {
        let (sha256, sha1) = compute_dual_checksums(b"payload");
        let expected = ExpectedChecksums {
            sha256: Some(sha256.clone()),
            sha1: Some(sha1.clone()),
        };
        assert!(verify_expected_checksums(true, &expected, Some(&sha256), Some(&sha1)).is_none());
    }

    #[test]
    fn test_verify_expected_checksums_sha256_mismatch_reported_first() {
        // When both digests are advertised and sha256 is the one that
        // disagrees, the reported error must call out sha256.
        let expected = ExpectedChecksums {
            sha256: Some("00".into()),
            sha1: Some("11".into()),
        };
        let result = verify_expected_checksums(true, &expected, Some("ff"), Some("22"));
        let msg = result.expect("mismatch");
        assert!(msg.contains("sha256"), "{}", msg);
    }

    #[test]
    fn test_verify_expected_checksums_case_insensitive() {
        // Nexus and Artifactory have both been observed emitting digests in
        // uppercase hex on older releases. Comparison must ignore case.
        let expected = ExpectedChecksums {
            sha256: None,
            sha1: Some("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709".into()),
        };
        let result = verify_expected_checksums(
            true,
            &expected,
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            Some("da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        );
        assert!(
            result.is_none(),
            "case-insensitive match failed: {:?}",
            result
        );
    }

    #[test]
    fn test_verify_expected_checksums_missing_local_digest_is_mismatch() {
        // If the source advertises a sha1 but for some reason the worker
        // has no local sha1, fail loudly instead of silently passing.
        let expected = ExpectedChecksums {
            sha256: None,
            sha1: Some("da39a3ee5e6b4b0d3255bfef95601890afd80709".into()),
        };
        let result = verify_expected_checksums(true, &expected, Some("abcd"), None);
        assert!(result.is_some());
    }

    #[test]
    fn test_expected_checksums_has_any() {
        assert!(!ExpectedChecksums::default().has_any());
        assert!(ExpectedChecksums {
            sha256: Some("x".into()),
            sha1: None,
        }
        .has_any());
        assert!(ExpectedChecksums {
            sha256: None,
            sha1: Some("y".into()),
        }
        .has_any());
    }

    // -----------------------------------------------------------------------
    // WorkerConfig.verify_checksums default (issue #856 plumbing)
    // -----------------------------------------------------------------------

    #[test]
    fn test_worker_config_default_verifies_checksums() {
        // Verification must be enabled by default so existing users do not
        // silently accept corrupted artifacts after an upgrade.
        let config = WorkerConfig::default();
        assert!(config.verify_checksums);
    }

    #[test]
    fn test_worker_config_verify_checksums_can_be_disabled() {
        let config = WorkerConfig {
            verify_checksums: false,
            ..WorkerConfig::default()
        };
        assert!(!config.verify_checksums);
    }

    // -----------------------------------------------------------------------
    // resolve_repos_for_provisioning — pre-pass before create_repository
    // (the fix for the silent-failure bug: process_job would previously
    // skip create_repository entirely; now we resolve each requested key
    // against the source's listing first.)
    // -----------------------------------------------------------------------

    use crate::services::artifactory_client::RepositoryListItem;

    fn mk_source_repo(key: &str, repo_type: &str, package_type: &str) -> RepositoryListItem {
        RepositoryListItem {
            key: key.into(),
            repo_type: repo_type.into(),
            package_type: package_type.into(),
            url: None,
            description: None,
            members: vec![],
            upstream_url: None,
        }
    }

    /// #7614: `exclude_repos` wins over an explicit list and over the empty
    /// list that means everything, and goes by source name.
    #[test]
    fn test_exclude_repos_leaves_repositories_out_7614() {
        let source = vec![
            mk_source_repo("releases", "LOCAL", "Maven"),
            mk_source_repo("snap-a", "LOCAL", "Maven"),
            mk_source_repo("snap-b", "LOCAL", "Npm"),
        ];
        let run = |include: &[&str], exclude: &[&str]| {
            let config = crate::models::migration::MigrationConfig {
                include_repos: include.iter().map(|s| s.to_string()).collect(),
                exclude_repos: exclude.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            };
            let mut plan = resolve_repos_for_provisioning(&config.include_repos, &source);
            let out = apply_repo_exclusions(&mut plan, &config);
            let kept: Vec<String> = plan.resolved.into_iter().map(|c| c.source_key).collect();
            (kept.join(" "), plan.missing.len(), out.len())
        };
        assert_eq!(run(&[], &["snap-a"]), ("releases snap-b".into(), 0, 1));
        assert_eq!(run(&[], &["snap-*"]), ("releases".into(), 0, 2));
        assert_eq!(
            run(&["releases", "snap-a"], &["snap-a"]),
            ("releases".into(), 0, 1)
        );
        // Everything included is excluded: nothing is left, not everything.
        assert_eq!(run(&["snap-a"], &["snap-a"]), (String::new(), 0, 1));
        // An excluded key the source does not have is not a failure.
        assert_eq!(
            run(&["releases", "gone"], &["gone"]),
            ("releases".into(), 0, 1)
        );
        assert_eq!(run(&[], &[]), ("releases snap-a snap-b".into(), 0, 0));
    }

    #[test]
    fn test_resolve_repos_all_present_and_supported() {
        let source = vec![
            mk_source_repo("maven-releases", "LOCAL", "Maven"),
            mk_source_repo("npm-releases", "LOCAL", "Npm"),
        ];
        let requested = vec!["maven-releases".to_string(), "npm-releases".to_string()];
        let plan = resolve_repos_for_provisioning(&requested, &source);
        assert_eq!(plan.resolved.len(), 2);
        assert!(plan.missing.is_empty());
        assert!(plan.unsupported.is_empty());
        let resolved_keys: Vec<&str> = plan
            .resolved
            .iter()
            .map(|c| c.target_key.as_str())
            .collect();
        assert!(resolved_keys.contains(&"maven-releases"));
        assert!(resolved_keys.contains(&"npm-releases"));
    }

    #[test]
    fn test_resolve_repos_missing_from_source_lands_in_missing_bucket() {
        let source = vec![mk_source_repo("maven-releases", "LOCAL", "Maven")];
        let requested = vec!["maven-releases".to_string(), "does-not-exist".to_string()];
        let plan = resolve_repos_for_provisioning(&requested, &source);
        assert_eq!(plan.resolved.len(), 1);
        assert_eq!(plan.missing, vec!["does-not-exist".to_string()]);
        assert!(plan.unsupported.is_empty());
    }

    #[test]
    fn test_resolve_repos_empty_request_resolves_all_source_repos() {
        // Empty `include_repos` means "every repository the source reports"
        // — matching the apt/yum/Bazel/Helm include-list convention. The
        // previous "empty == migrate nothing" behavior caused jobs created
        // with the default empty list to silently no-op (issue #1901).
        let source = vec![
            mk_source_repo("maven-releases", "LOCAL", "Maven"),
            mk_source_repo("npm-releases", "LOCAL", "Npm"),
        ];
        let plan = resolve_repos_for_provisioning(&[], &source);
        assert_eq!(plan.resolved.len(), 2);
        assert!(plan.missing.is_empty());
        assert!(plan.unsupported.is_empty());
        let resolved_keys: Vec<&str> = plan
            .resolved
            .iter()
            .map(|c| c.target_key.as_str())
            .collect();
        assert!(resolved_keys.contains(&"maven-releases"));
        assert!(resolved_keys.contains(&"npm-releases"));
    }

    #[test]
    fn test_resolve_repos_empty_request_routes_unsupported_source_repos_to_unsupported_bucket() {
        // Even in the "empty == all" path, an unmappable source repo type
        // must land in `unsupported` rather than poison the rest of the
        // plan or short-circuit the whole job.
        let source = vec![
            mk_source_repo("maven-releases", "LOCAL", "Maven"),
            mk_source_repo("weird-repo", "BOGUS_TYPE", "Maven"),
        ];
        let plan = resolve_repos_for_provisioning(&[], &source);
        assert_eq!(plan.resolved.len(), 1);
        assert_eq!(plan.resolved[0].target_key, "maven-releases");
        assert!(plan.missing.is_empty());
        assert_eq!(plan.unsupported.len(), 1);
        assert_eq!(plan.unsupported[0].repo_key, "weird-repo");
    }

    #[test]
    fn test_resolve_repos_empty_request_with_empty_source_yields_empty_plan() {
        // When both sides are empty there really is nothing to migrate;
        // verify we return a fully empty plan (caller turns that into a
        // "no repositories to migrate" warning).
        let plan = resolve_repos_for_provisioning(&[], &[]);
        assert!(plan.resolved.is_empty());
        assert!(plan.missing.is_empty());
        assert!(plan.unsupported.is_empty());
    }

    #[test]
    fn test_resolve_repos_extra_source_repos_are_ignored() {
        // Source has repos we did NOT request; those should not show up
        // anywhere in the plan.
        let source = vec![
            mk_source_repo("maven-releases", "LOCAL", "Maven"),
            mk_source_repo("unrequested-repo", "LOCAL", "Generic"),
        ];
        let requested = vec!["maven-releases".to_string()];
        let plan = resolve_repos_for_provisioning(&requested, &source);
        assert_eq!(plan.resolved.len(), 1);
        assert_eq!(plan.resolved[0].target_key, "maven-releases");
        assert!(plan.missing.is_empty());
        assert!(plan.unsupported.is_empty());
    }

    #[test]
    fn test_resolve_repos_unsupported_repo_type_lands_in_unsupported_bucket() {
        // `prepare_repository_migration` rejects unknown repo types via
        // RepositoryType::from_artifactory; we surface that here as
        // `unsupported` rather than panicking or pretending the key is
        // missing from source.
        let source = vec![mk_source_repo("weird-repo", "BOGUS_TYPE", "Maven")];
        let requested = vec!["weird-repo".to_string()];
        let plan = resolve_repos_for_provisioning(&requested, &source);
        assert!(plan.resolved.is_empty());
        assert!(plan.missing.is_empty());
        assert_eq!(plan.unsupported.len(), 1);
        assert_eq!(plan.unsupported[0].repo_key, "weird-repo");
        assert!(!plan.unsupported[0].reason.is_empty());
    }

    #[test]
    fn test_resolve_repos_target_key_matches_source_key_by_default() {
        // resolve keeps target_key == source_key; renames happen in apply_repo_mappings.
        let source = vec![mk_source_repo("maven-releases", "LOCAL", "Maven")];
        let requested = vec!["maven-releases".to_string()];
        let plan = resolve_repos_for_provisioning(&requested, &source);
        assert_eq!(plan.resolved.len(), 1);
        let cfg = &plan.resolved[0];
        assert_eq!(cfg.source_key, "maven-releases");
        assert_eq!(cfg.target_key, "maven-releases");
    }

    /// A mapped target must clear the same bar a hand-created repository key
    /// does. Without this, `..` reaches `build_storage_path`, which for a
    /// filesystem backend concatenates `{storage_base}/{target_key}` -- so the
    /// repository's storage root escapes the configured base and migrated bytes
    /// are written outside it as the server process user.
    #[test]
    fn test_apply_repo_mappings_rejects_invalid_target_keys() {
        let source = vec![mk_source_repo("src-repo", "LOCAL", "Generic")];
        let requested = vec!["src-repo".to_string()];

        for bad in [
            "../../../../tmp/ak-escape", // path traversal out of storage_base
            "slash/in/key",              // nested path
            "-leading-hyphen",
            ".leading-dot",
            "has space",
            "\u{0430}dmin-cyrillic", // homoglyph: renders as "admin-cyrillic"
            "",
        ] {
            let mut plan = resolve_repos_for_provisioning(&requested, &source);
            let mut mappings = std::collections::HashMap::new();
            mappings.insert("src-repo".to_string(), bad.to_string());
            let err = apply_repo_mappings(&mut plan.resolved, &mappings)
                .expect_err(&format!("target {bad:?} must be rejected"));
            assert!(
                err.contains("invalid"),
                "error should name the offending target: {err}"
            );
            // And the rename must not have been applied on the way out.
            assert_eq!(plan.resolved[0].target_key, "src-repo");
        }

        // An over-long key is rejected too (repositories.key is VARCHAR(255)
        // with no CHECK, so nothing downstream would catch it).
        let mut plan = resolve_repos_for_provisioning(&requested, &source);
        let mut mappings = std::collections::HashMap::new();
        mappings.insert("src-repo".to_string(), "x".repeat(129));
        assert!(apply_repo_mappings(&mut plan.resolved, &mappings).is_err());

        // Control: a well-formed target still applies.
        let mut plan = resolve_repos_for_provisioning(&requested, &source);
        let mut mappings = std::collections::HashMap::new();
        mappings.insert("src-repo".to_string(), "good-target_1.0".to_string());
        apply_repo_mappings(&mut plan.resolved, &mappings).expect("valid target");
        assert_eq!(plan.resolved[0].target_key, "good-target_1.0");
    }

    /// Two sources mapped onto one target would transfer both repositories'
    /// artifacts into the same destination, colliding by artifact path.
    #[test]
    fn test_apply_repo_mappings_rejects_duplicate_targets() {
        let source = vec![
            mk_source_repo("repo-a", "LOCAL", "Generic"),
            mk_source_repo("repo-b", "LOCAL", "Generic"),
        ];
        let requested = vec!["repo-a".to_string(), "repo-b".to_string()];
        let mut plan = resolve_repos_for_provisioning(&requested, &source);
        let mut mappings = std::collections::HashMap::new();
        mappings.insert("repo-a".to_string(), "merged".to_string());
        mappings.insert("repo-b".to_string(), "merged".to_string());
        let err = apply_repo_mappings(&mut plan.resolved, &mappings)
            .expect_err("two sources onto one target must be rejected");
        assert!(err.contains("cannot share one destination"), "{err}");
    }

    /// `repo-a -> repo-b` while `repo-b` also migrates under its own key.
    #[test]
    fn test_apply_repo_mappings_rejects_target_taken_by_unmapped_repo() {
        let source = vec![
            mk_source_repo("repo-a", "LOCAL", "Generic"),
            mk_source_repo("repo-b", "LOCAL", "Generic"),
        ];
        let requested = vec!["repo-a".to_string(), "repo-b".to_string()];
        let mut plan = resolve_repos_for_provisioning(&requested, &source);
        let mut mappings = std::collections::HashMap::new();
        mappings.insert("repo-a".to_string(), "repo-b".to_string());
        let err = apply_repo_mappings(&mut plan.resolved, &mappings)
            .expect_err("mapping onto another migrating repo must be rejected");
        assert!(err.contains("cannot share one destination"), "{err}");
    }

    #[test]
    fn test_apply_repo_mappings_allows_duplicate_request_of_one_repo() {
        let source = vec![mk_source_repo("repo-a", "LOCAL", "Generic")];
        let requested = vec!["repo-a".to_string(), "repo-a".to_string()];
        let mut plan = resolve_repos_for_provisioning(&requested, &source);
        let mut mappings = std::collections::HashMap::new();
        mappings.insert("repo-a".to_string(), "renamed".to_string());
        apply_repo_mappings(&mut plan.resolved, &mappings).expect("self is not a collision");
        assert!(plan.resolved.iter().all(|c| c.target_key == "renamed"));
    }

    #[test]
    fn test_apply_repo_mappings_overrides_only_mapped_target_key() {
        // Only the mapped repo's target_key changes; source_key and the rest stay put.
        let source = vec![
            mk_source_repo("network-team-python", "LOCAL", "Generic"),
            mk_source_repo("bridge-release-candidates", "LOCAL", "Generic"),
        ];
        let requested = vec![
            "network-team-python".to_string(),
            "bridge-release-candidates".to_string(),
        ];
        let mut plan = resolve_repos_for_provisioning(&requested, &source);
        let mut mappings = std::collections::HashMap::new();
        mappings.insert(
            "network-team-python".to_string(),
            "network-pypi".to_string(),
        );
        apply_repo_mappings(&mut plan.resolved, &mappings).expect("valid mappings");

        let renamed = plan
            .resolved
            .iter()
            .find(|c| c.source_key == "network-team-python")
            .unwrap();
        assert_eq!(renamed.target_key, "network-pypi");
        let untouched = plan
            .resolved
            .iter()
            .find(|c| c.source_key == "bridge-release-candidates")
            .unwrap();
        assert_eq!(untouched.target_key, "bridge-release-candidates");
    }

    #[test]
    fn test_apply_repo_mappings_empty_is_noop() {
        // The common no-rename case: an empty mapping leaves every target_key
        // as resolve set it (== source_key).
        let source = vec![mk_source_repo("maven-releases", "LOCAL", "Maven")];
        let requested = vec!["maven-releases".to_string()];
        let mut plan = resolve_repos_for_provisioning(&requested, &source);
        apply_repo_mappings(&mut plan.resolved, &std::collections::HashMap::new())
            .expect("empty mappings are always valid");
        let cfg = plan.resolved.first().unwrap();
        assert_eq!(cfg.target_key, cfg.source_key);
        assert_eq!(cfg.target_key, "maven-releases");
    }

    /// A dry run reports what would move and writes nothing: no destination
    /// repository, no `artifacts` row, no `migration_items`. The mock panics on
    /// download, so entering the transfer path at all fails the test.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_process_job_dry_run_reports_counts_and_writes_nothing() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::artifactory_client::{
            AqlRange, AqlResponse, AqlResult, ArtifactoryError, PropertiesResponse,
        };
        use crate::services::source_registry::SourceRegistry;
        use async_trait::async_trait;
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        const ARTIFACT_SIZE: i64 = 4242;

        struct DryRunSource;

        #[async_trait]
        impl SourceRegistry for DryRunSource {
            async fn ping(&self) -> Result<bool, ArtifactoryError> {
                Ok(true)
            }
            async fn get_version(
                &self,
            ) -> Result<crate::services::artifactory_client::SystemVersionResponse, ArtifactoryError>
            {
                unimplemented!("not called by process_job")
            }
            async fn list_repositories(
                &self,
            ) -> Result<
                Vec<crate::services::artifactory_client::RepositoryListItem>,
                ArtifactoryError,
            > {
                // A group over the renamed repo too, so the dry run also has
                // membership it would have to correlate.
                let mut group = mk_source_repo("dry-group", "GROUP", "Generic");
                group.members = vec!["dry-src".to_string()];
                Ok(vec![
                    mk_source_repo("dry-src", "LOCAL", "Generic"),
                    mk_source_repo("dry-left-out", "LOCAL", "Generic"),
                    mk_source_repo("dry-remote", "REMOTE", "Generic"),
                    group,
                ])
            }
            async fn list_artifacts(
                &self,
                repo_key: &str,
                offset: i64,
                limit: i64,
            ) -> Result<AqlResponse, ArtifactoryError> {
                // One artifact to move and one that exclude_paths leaves out,
                // then an empty page ends pagination; reads must use the
                // SOURCE key. The excluded repository must not be read (#7614),
                // nor the cache of the remote one (#7687).
                assert_eq!(repo_key, "dry-src", "source must be read by source key");
                let results = if offset == 0 {
                    ["pkg/1.0", "pkg/snapshots/1.1"]
                        .map(|path| AqlResult {
                            possible_duplicate: false,
                            repo: repo_key.to_string(),
                            path: path.into(),
                            name: "thing.tar.gz".into(),
                            size: Some(ARTIFACT_SIZE),
                            created: None,
                            modified: None,
                            last_downloaded: None,
                            sha256: None,
                            actual_sha1: None,
                        })
                        .to_vec()
                } else {
                    vec![]
                };
                Ok(AqlResponse {
                    incomplete: false,
                    results,
                    range: AqlRange {
                        start_pos: offset,
                        end_pos: offset + limit,
                        total: 1,
                    },
                })
            }
            async fn download_artifact(
                &self,
                _repo_key: &str,
                _path: &str,
            ) -> Result<bytes::Bytes, ArtifactoryError> {
                panic!("a dry run must not download anything");
            }
            async fn get_properties(
                &self,
                _repo_key: &str,
                _path: &str,
            ) -> Result<PropertiesResponse, ArtifactoryError> {
                panic!("a dry run must not read artifact properties");
            }
            fn source_type(&self) -> &'static str {
                "dry-run-mock"
            }
        }

        let conn_id: Uuid = sqlx::query_scalar(
            "INSERT INTO source_connections (name, url, auth_type, credentials_enc, source_type) \
             VALUES ($1, 'http://source.local', 'basic_auth', $2, 'nexus') RETURNING id",
        )
        .bind(format!("dry-run-conn-{}", Uuid::new_v4()))
        .bind(vec![1u8, 2, 3])
        .fetch_one(&pool)
        .await
        .expect("seed source connection");

        // Rename on import, so the dry run also exercises the mapped target.
        let target_key = format!("dry-dst-{}", Uuid::new_v4().simple());
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO migration_jobs (source_connection_id, job_type, config) \
             VALUES ($1, 'full', $2) RETURNING id",
        )
        .bind(conn_id)
        .bind(serde_json::json!({
            "include_repos": ["dry-src", "dry-group", "dry-left-out", "dry-remote"],
            "include_cached_remote": false,
            "exclude_repos": ["dry-left-*"],
            "exclude_paths": ["**/snapshots/**"],
            "repo_mappings": { "dry-src": target_key },
            "dry_run": true,
        }))
        .fetch_one(&pool)
        .await
        .expect("seed migration job");

        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let worker = MigrationWorker::new(
            pool.clone(),
            registry,
            WorkerConfig {
                dry_run: true,
                ..WorkerConfig::default()
            },
            CancellationToken::new(),
        );

        let (tx, mut rx) = mpsc::channel(8);
        worker
            .process_job(
                job_id,
                Arc::new(DryRunSource),
                ConflictResolution::Skip,
                Some(tx),
            )
            .await
            .expect("dry run must not fail the job");

        let mut last: Option<ProgressUpdate> = None;
        while let Ok(update) = rx.try_recv() {
            last = Some(update);
        }
        let final_update = last.expect("final progress update");
        assert_eq!(
            final_update.completed, 1,
            "dry run must report the artifact it would transfer"
        );
        assert_eq!(final_update.transferred_bytes, ARTIFACT_SIZE);
        assert_eq!(final_update.failed, 0);

        let repo_created: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM repositories WHERE key = $1)")
                .bind(&target_key)
                .fetch_one(&pool)
                .await
                .expect("repo existence check");
        assert!(
            !repo_created,
            "dry run created the destination repository '{target_key}'"
        );

        let group_created: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM repositories WHERE key = 'dry-group')",
        )
        .fetch_one(&pool)
        .await
        .expect("group existence check");
        assert!(!group_created, "dry run created the virtual repository");

        let items: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM migration_items WHERE job_id = $1")
                .bind(job_id)
                .fetch_one(&pool)
                .await
                .expect("item count");
        assert_eq!(items, 0, "dry run wrote migration_items");

        let _ = sqlx::query("DELETE FROM migration_jobs WHERE id = $1")
            .bind(job_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM source_connections WHERE id = $1")
            .bind(conn_id)
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // #3380: pause/cancel mid-repository must not be overwritten by a
    // terminal status (DB-gated via try_pool)
    // -----------------------------------------------------------------------

    /// How the mock source interrupts the worker while it is mid-repository.
    #[derive(Clone, Copy)]
    enum MockInterrupt {
        /// Nothing interrupts: the listing drains empty (uninterrupted control).
        None,
        /// The operator paused/cancelled through the API — the mock flips the
        /// `migration_jobs` row to this status, which is what both
        /// `is_paused` and `finalize_job_status`'s guard read.
        JobStatus(&'static str),
        /// The worker's own cancellation token fires while the job row stays
        /// `running`. Nothing in the database records the interruption, so
        /// `finalize_job_status`'s `WHERE status NOT IN ('paused','cancelled')`
        /// guard matches and only the `RepoProcessOutcome::Interrupted`
        /// propagation can stop the terminal write.
        CancelToken,
        /// The process shutdown token the worker's token is a child of fires
        /// mid-listing, with the job row still `running` (#6253).
        Shutdown,
        /// The worker's claim renewal reports the claim lost mid-listing (the
        /// janitor or another worker took the job), and the spawner's
        /// forwarder cancels the worker's token in response (#6305).
        ClaimLost,
        /// The operator pauses/cancels AFTER the last per-artifact check: the
        /// mock flips the job row to this status while returning an EMPTY
        /// listing, so the repository completes cleanly and the run walks all
        /// the way to `finalize_job_status`, whose guard then matches zero
        /// rows (#3498's second log site).
        JobStatusOnDrain(&'static str),
    }

    /// Mock source registry whose artifact listing interrupts the job as a
    /// side effect, simulating an operator pressing pause/cancel while the
    /// worker is mid-repository. The per-artifact check must interrupt the
    /// job before the first transfer, so downloading panics.
    struct InterruptingSource {
        pool: sqlx::PgPool,
        job_id: Uuid,
        repo_key: String,
        interrupt: MockInterrupt,
        /// The same token the worker under test holds, so
        /// [`MockInterrupt::CancelToken`] can fire it mid-listing.
        cancel_token: CancellationToken,
        /// The parent of `cancel_token`, fired by [`MockInterrupt::Shutdown`].
        shutdown_token: CancellationToken,
        /// The worker's claim-lost token, fired by [`MockInterrupt::ClaimLost`].
        claim_lost: CancellationToken,
    }

    #[async_trait::async_trait]
    impl crate::services::source_registry::SourceRegistry for InterruptingSource {
        async fn ping(
            &self,
        ) -> Result<bool, crate::services::artifactory_client::ArtifactoryError> {
            Ok(true)
        }
        async fn get_version(
            &self,
        ) -> Result<
            crate::services::artifactory_client::SystemVersionResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            unimplemented!("not called by process_job")
        }
        async fn list_repositories(
            &self,
        ) -> Result<
            Vec<crate::services::artifactory_client::RepositoryListItem>,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(vec![mk_source_repo(&self.repo_key, "LOCAL", "Generic")])
        }
        async fn list_artifacts(
            &self,
            repo_key: &str,
            offset: i64,
            limit: i64,
        ) -> Result<
            crate::services::artifactory_client::AqlResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            use crate::services::artifactory_client::{AqlRange, AqlResponse, AqlResult};
            match self.interrupt {
                MockInterrupt::None => {
                    return Ok(AqlResponse {
                        incomplete: false,
                        results: vec![],
                        range: AqlRange {
                            start_pos: offset,
                            end_pos: offset,
                            total: 0,
                        },
                    });
                }
                MockInterrupt::JobStatus(status) => {
                    sqlx::query("UPDATE migration_jobs SET status = $1 WHERE id = $2")
                        .bind(status)
                        .bind(self.job_id)
                        .execute(&self.pool)
                        .await
                        .expect("flip job status mid-listing");
                }
                MockInterrupt::CancelToken => self.cancel_token.cancel(),
                MockInterrupt::Shutdown => self.shutdown_token.cancel(),
                MockInterrupt::ClaimLost => {
                    self.claim_lost.cancel();
                    self.cancel_token.cancel();
                }
                MockInterrupt::JobStatusOnDrain(status) => {
                    sqlx::query("UPDATE migration_jobs SET status = $1 WHERE id = $2")
                        .bind(status)
                        .bind(self.job_id)
                        .execute(&self.pool)
                        .await
                        .expect("flip job status while draining");
                    // Empty page: the repository completes with no artifact
                    // for the per-artifact check to interrupt on, so the run
                    // reaches finalize_job_status with the flipped status.
                    return Ok(AqlResponse {
                        incomplete: false,
                        results: vec![],
                        range: AqlRange {
                            start_pos: offset,
                            end_pos: offset,
                            total: 0,
                        },
                    });
                }
            }
            Ok(AqlResponse {
                incomplete: false,
                results: vec![AqlResult {
                    possible_duplicate: false,
                    repo: repo_key.to_string(),
                    path: "pkg/1.0".into(),
                    name: "thing.tar.gz".into(),
                    size: Some(1234),
                    created: None,
                    modified: None,
                    last_downloaded: None,
                    sha256: None,
                    actual_sha1: None,
                }],
                range: AqlRange {
                    start_pos: offset,
                    end_pos: offset + limit,
                    total: 1,
                },
            })
        }
        async fn download_artifact(
            &self,
            _repo_key: &str,
            _path: &str,
        ) -> Result<bytes::Bytes, crate::services::artifactory_client::ArtifactoryError> {
            panic!("an interrupted job must not transfer artifacts");
        }
        async fn get_properties(
            &self,
            _repo_key: &str,
            _path: &str,
        ) -> Result<
            crate::services::artifactory_client::PropertiesResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            panic!("an interrupted job must not read artifact properties");
        }
        fn source_type(&self) -> &'static str {
            "interrupting-mock"
        }
    }

    /// Seed a source connection and a single-repository migration job, and
    /// return `(repo_key, conn_id, job_id)`.
    ///
    /// Shared by the #3380 interruption fixtures and the #3378 progress
    /// fixtures below so both start from the same row: a job whose counters
    /// and totals are all at the zero the schema defaults them to.
    async fn seed_single_repo_job(pool: &sqlx::PgPool, prefix: &str) -> (String, Uuid, Uuid) {
        let repo_key = format!("{prefix}-{}", Uuid::new_v4().simple());
        let conn_id: Uuid = sqlx::query_scalar(
            "INSERT INTO source_connections (name, url, auth_type, credentials_enc, source_type) \
             VALUES ($1, 'http://source.local', 'basic_auth', $2, 'nexus') RETURNING id",
        )
        .bind(format!("{prefix}-conn-{}", Uuid::new_v4()))
        .bind(vec![1u8, 2, 3])
        .fetch_one(pool)
        .await
        .expect("seed source connection");
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO migration_jobs (source_connection_id, job_type, config) \
             VALUES ($1, 'full', $2) RETURNING id",
        )
        .bind(conn_id)
        .bind(serde_json::json!({ "include_repos": [repo_key.as_str()] }))
        .fetch_one(pool)
        .await
        .expect("seed migration job");
        (repo_key, conn_id, job_id)
    }

    /// Seed a single-repo job, run it through `process_job` against an
    /// [`InterruptingSource`], and return the job's
    /// `(status, finished_at IS NOT NULL)` after the worker returns. Cleans
    /// up the provisioned repository row; the job and connection are the
    /// caller's to delete once done asserting.
    async fn run_single_repo_job(
        pool: &sqlx::PgPool,
        prefix: &str,
        interrupt: MockInterrupt,
    ) -> (Uuid, Uuid, String, bool) {
        let (repo_key, conn_id, job_id) = seed_single_repo_job(pool, prefix).await;

        let staging = tempfile::tempdir().expect("tempdir");
        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let shutdown_token = CancellationToken::new();
        let cancel_token = shutdown_token.child_token();
        let claim_lost = CancellationToken::new();
        let worker = MigrationWorker::new(
            pool.clone(),
            registry,
            WorkerConfig {
                staging_path: staging.path().to_str().unwrap().to_string(),
                ..WorkerConfig::default()
            },
            cancel_token.clone(),
        )
        .with_shutdown_token(shutdown_token.clone())
        .with_claim_lost_token(claim_lost.clone());

        worker
            .process_job(
                job_id,
                Arc::new(InterruptingSource {
                    pool: pool.clone(),
                    job_id,
                    repo_key: repo_key.clone(),
                    interrupt,
                    cancel_token,
                    shutdown_token,
                    claim_lost,
                }),
                ConflictResolution::Skip,
                None,
            )
            .await
            .expect("process_job must not error");

        let (status, finished): (String, bool) = sqlx::query_as(
            "SELECT status, finished_at IS NOT NULL FROM migration_jobs WHERE id = $1",
        )
        .bind(job_id)
        .fetch_one(pool)
        .await
        .expect("read job row");

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(pool)
            .await;

        (job_id, conn_id, status, finished)
    }

    /// Delete a test job and then its source connection (FK order).
    async fn cleanup_single_repo_job(pool: &sqlx::PgPool, job_id: Uuid, conn_id: Uuid) {
        let _ = sqlx::query("DELETE FROM migration_jobs WHERE id = $1")
            .bind(job_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM source_connections WHERE id = $1")
            .bind(conn_id)
            .execute(pool)
            .await;
    }

    /// Pausing a single-repo job mid-listing must leave it paused and
    /// resumable. Pre-fix, the per-artifact pause check returned the same
    /// `Ok` as a fully drained repository, so `process_job` walked on and
    /// stamped the paused job Completed with a `finished_at` — after which
    /// resume rejected the job and the UI offered only delete (issue #3380).
    #[tokio::test]
    async fn test_process_job_pause_during_final_repo_stays_paused_3380() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (job_id, conn_id, status, finished) =
            run_single_repo_job(&pool, "pause-src", MockInterrupt::JobStatus("paused")).await;

        assert_eq!(status, "paused", "pause must survive the final repository");
        assert!(!finished, "a paused job must not be stamped finished");

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// Cancelling mid-listing takes the same interruption path (`is_paused`
    /// matches both 'paused' and 'cancelled'): the job must stay cancelled
    /// instead of being overwritten by Completed (issue #3380).
    #[tokio::test]
    async fn test_process_job_cancel_during_final_repo_stays_cancelled_3380() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (job_id, conn_id, status, finished) =
            run_single_repo_job(&pool, "cancel-src", MockInterrupt::JobStatus("cancelled")).await;

        assert_eq!(
            status, "cancelled",
            "cancel must survive the final repository"
        );
        assert!(
            !finished,
            "the worker must not stamp a cancelled job finished"
        );

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// Control for #3380: a job that runs to the end still lands Completed
    /// with `finished_at` stamped — the guarded finalize skips only
    /// paused/cancelled jobs, never a running one.
    #[tokio::test]
    async fn test_process_job_uninterrupted_still_completes_with_finished_at() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (job_id, conn_id, status, finished) =
            run_single_repo_job(&pool, "complete-src", MockInterrupt::None).await;

        assert_eq!(status, "completed", "an uninterrupted job still completes");
        assert!(finished, "an uninterrupted job still gets finished_at");

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// Isolation proof for this fix's *headline* mechanism (#3380): the
    /// `RepoProcessOutcome::Interrupted` propagation must stop the terminal
    /// write **on its own**, with no help from `finalize_job_status`'s
    /// paused/cancelled guard.
    ///
    /// The two mechanisms are deliberately redundant for an operator-driven
    /// pause: the job row already reads `paused`, so the guard alone keeps
    /// that row correct and the pause/cancel tests above stay green even if
    /// the interruption is swallowed and `process_job` walks on. Without a
    /// case that separates them, deleting the `Interrupted` return would be
    /// invisible to CI (the compiler would only note the variant is never
    /// constructed).
    ///
    /// Here the interruption arrives on the worker's own cancellation token
    /// while the job row is still `running`. Nothing in the database records
    /// it, so the guard's `WHERE status NOT IN ('paused','cancelled')`
    /// matches: if the repository loop reports `Completed`, the job is
    /// finalized `completed` with `finished_at` and a cancelled migration is
    /// reported as a clean success. Only the distinct `Interrupted` outcome
    /// prevents that.
    #[tokio::test]
    async fn test_process_job_token_cancel_during_final_repo_is_not_finalized_3380() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (job_id, conn_id, status, finished) =
            run_single_repo_job(&pool, "token-cancel-src", MockInterrupt::CancelToken).await;

        assert_ne!(
            status, "completed",
            "a token cancel mid-repository must not be finalized as a success; \
             the job row never leaves 'running', so only the Interrupted \
             outcome can stop the terminal write"
        );
        assert_eq!(
            status, "cancelled",
            "the interruption must be recorded as a cancel"
        );
        assert!(
            !finished,
            "an interrupted job must not be stamped finished_at"
        );

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// A backend shutting down mid-job leaves the job `paused`, not
    /// `cancelled` or `running`, so `/resume` can finish it (#6253).
    #[tokio::test]
    async fn test_process_job_shutdown_during_repo_pauses_the_job_6253() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (job_id, conn_id, status, finished) =
            run_single_repo_job(&pool, "shutdown-src", MockInterrupt::Shutdown).await;

        assert_eq!(status, "paused", "a shutdown must leave the job resumable");
        assert!(!finished, "a paused job must not be stamped finished");

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// A worker whose claim was lost stops on the cancelled token but writes
    /// no status: the row now belongs to the janitor or to the worker that
    /// resumed it, so stamping it `cancelled` would wreck that run (#6305).
    #[tokio::test]
    async fn test_process_job_claim_lost_stops_without_writing_status_6305() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (job_id, conn_id, status, finished) =
            run_single_repo_job(&pool, "claimlost-src", MockInterrupt::ClaimLost).await;

        assert_eq!(
            status, "running",
            "a worker that lost its claim must leave the row to its new owner"
        );
        assert!(
            !finished,
            "a worker that lost its claim must not finish the job"
        );

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// Hand `job_id` to another worker: `running` under a fresh claim token,
    /// as a resume elsewhere leaves it. Returns that token.
    async fn take_over_job(pool: &sqlx::PgPool, job_id: Uuid) -> Uuid {
        let theirs = Uuid::new_v4();
        sqlx::query(
            "UPDATE migration_jobs SET status = 'running', claimed_by = 'other-pod:1:x', \
             claim_token = $2, claim_expires_at = NOW() + interval '5 minutes' WHERE id = $1",
        )
        .bind(job_id)
        .bind(theirs)
        .execute(pool)
        .await
        .expect("take the job over");
        theirs
    }

    /// The window before the renewal notices a takeover (#6305): the old
    /// worker's final writes, each guarded by its claim token, leave the new
    /// owner's row alone, while a service holding the row's token still
    /// writes.
    #[tokio::test]
    async fn test_writes_under_a_taken_over_claim_are_rejected_6305() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (_repo, conn_id, job_id) = seed_single_repo_job(&pool, "takeover-svc").await;
        let theirs = take_over_job(&pool, job_id).await;
        let stale = MigrationService::new(pool.clone()).with_claim_token(Some(Uuid::new_v4()));

        assert!(!stale.holds_claim(job_id).await.expect("holds_claim"));
        assert!(!stale
            .update_job_totals(job_id, 9, 900, SourceView::Complete)
            .await
            .expect("totals"));
        assert!(!stale
            .update_job_progress(job_id, 9, 0, 0, 900, SourceView::Complete)
            .await
            .expect("progress"));
        assert!(!stale
            .record_job_warning(job_id, "stale warning")
            .await
            .expect("warning"));
        assert!(!stale
            .finalize_job_status(job_id, MigrationJobStatus::Completed)
            .await
            .expect("finalize"));
        assert!(!stale
            .pause_running_job(job_id)
            .await
            .expect("shutdown pause"));
        stale
            .update_job_status(job_id, MigrationJobStatus::Cancelled)
            .await
            .expect("status");

        let row: (String, bool, i32, i32, Option<String>, Option<Uuid>) = sqlx::query_as(
            "SELECT status, finished_at IS NOT NULL, total_items, completed_items, \
             error_summary, claim_token FROM migration_jobs WHERE id = $1",
        )
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .expect("read job row");
        assert_eq!(
            row,
            ("running".to_string(), false, 0, 0, None, Some(theirs)),
            "a stale worker wrote onto the new owner's row"
        );

        // Control: the owner's own token still writes.
        let owner = MigrationService::new(pool.clone()).with_claim_token(Some(theirs));
        assert!(owner.holds_claim(job_id).await.expect("holds_claim"));
        assert!(owner
            .finalize_job_status(job_id, MigrationJobStatus::Completed)
            .await
            .expect("finalize"));

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// A worker whose job was taken over before it finished, with no loss
    /// signal yet (the renewal has not run), still leaves the row to the new
    /// owner instead of stamping it `completed` (#6305).
    #[tokio::test]
    async fn test_process_job_taken_over_before_renewal_does_not_finalize_6305() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "takeover-run").await;
        let theirs = take_over_job(&pool, job_id).await;

        let staging = tempfile::tempdir().expect("tempdir");
        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let shutdown_token = CancellationToken::new();
        let cancel_token = shutdown_token.child_token();
        let worker = MigrationWorker::new(
            pool.clone(),
            registry,
            WorkerConfig {
                staging_path: staging.path().to_str().unwrap().to_string(),
                ..WorkerConfig::default()
            },
            cancel_token.clone(),
        )
        .with_shutdown_token(shutdown_token.clone())
        .with_claim_token(Some(Uuid::new_v4()));
        worker
            .process_job(
                job_id,
                Arc::new(InterruptingSource {
                    pool: pool.clone(),
                    job_id,
                    repo_key: repo_key.clone(),
                    interrupt: MockInterrupt::None,
                    cancel_token,
                    shutdown_token,
                    claim_lost: CancellationToken::new(),
                }),
                ConflictResolution::Skip,
                None,
            )
            .await
            .expect("process_job must not error");

        let row: (String, bool, Option<String>, Option<Uuid>) = sqlx::query_as(
            "SELECT status, finished_at IS NOT NULL, error_summary, claim_token \
             FROM migration_jobs WHERE id = $1",
        )
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .expect("read job row");
        assert_eq!(
            row,
            ("running".to_string(), false, None, Some(theirs)),
            "the taken-over worker finalized the new owner's job"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    // -----------------------------------------------------------------------
    // #3378: the job row carries a real denominator AND a real numerator
    // (DB-gated via try_pool)
    // -----------------------------------------------------------------------

    /// The `migration_jobs` columns both progress readers divide.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct JobCounters {
        total_items: i32,
        total_bytes: i64,
        completed_items: i32,
        failed_items: i32,
        skipped_items: i32,
        /// The column `generate_report` publishes as
        /// `summary.total_bytes_transferred`.
        transferred_bytes: i64,
    }

    impl JobCounters {
        /// What `GET /migration/jobs/{id}` and the SSE stream would show for
        /// a job in `status` holding these counters.
        fn reported_percent(&self, status: &str) -> f64 {
            crate::models::migration::reported_progress_percent(
                status,
                self.total_items,
                self.completed_items,
                self.failed_items,
                self.skipped_items,
            )
        }
    }

    async fn read_job_counters(pool: &sqlx::PgPool, job_id: Uuid) -> JobCounters {
        let row: (i32, i64, i32, i32, i32, i64) = sqlx::query_as(
            "SELECT total_items, total_bytes, completed_items, failed_items, skipped_items, \
                    transferred_bytes \
             FROM migration_jobs WHERE id = $1",
        )
        .bind(job_id)
        .fetch_one(pool)
        .await
        .expect("read job counters");
        JobCounters {
            total_items: row.0,
            total_bytes: row.1,
            completed_items: row.2,
            failed_items: row.3,
            skipped_items: row.4,
            transferred_bytes: row.5,
        }
    }

    async fn read_job_status(pool: &sqlx::PgPool, job_id: Uuid) -> String {
        sqlx::query_scalar("SELECT status FROM migration_jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(pool)
            .await
            .expect("read job status")
    }

    /// Build the AQL page a mock source should answer with for
    /// `offset`/`limit` over `artifacts`. Shared by the mocks below so they
    /// paginate identically to one another.
    fn mock_artifact_page(
        artifacts: &[(String, i64)],
        repo_key: &str,
        offset: i64,
        limit: i64,
    ) -> crate::services::artifactory_client::AqlResponse {
        use crate::services::artifactory_client::{AqlRange, AqlResponse, AqlResult};

        let start = (offset.max(0) as usize).min(artifacts.len());
        let end = start
            .saturating_add(limit.max(0) as usize)
            .min(artifacts.len());
        let results: Vec<AqlResult> = artifacts[start..end]
            .iter()
            .map(|(name, size)| AqlResult {
                possible_duplicate: false,
                repo: repo_key.to_string(),
                path: "pkg/1.0".into(),
                name: name.clone(),
                size: Some(*size),
                created: None,
                modified: None,
                last_downloaded: None,
                sha256: None,
                actual_sha1: None,
            })
            .collect();

        AqlResponse {
            incomplete: false,
            range: AqlRange {
                start_pos: offset,
                end_pos: offset + limit,
                total: results.len() as i64,
            },
            results,
        }
    }

    /// The body a mock source should serve for `path`: exactly the number of
    /// bytes the listing advertised for that artifact.
    fn mock_artifact_body(artifacts: &[(String, i64)], path: &str) -> bytes::Bytes {
        let name = extract_name_from_path(path);
        let size = artifacts
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, size)| *size)
            .unwrap_or(0);
        bytes::Bytes::from(vec![b'x'; size as usize])
    }

    /// Mock source that enumerates a fixed artifact list one page at a time
    /// and samples the job row as it goes, so a test can assert on what a
    /// client polling mid-run would have been shown rather than only on the
    /// row the run leaves behind.
    struct EnumeratingSource {
        pool: sqlx::PgPool,
        job_id: Uuid,
        repo_key: String,
        /// `(name, size)` for every artifact the source advertises.
        artifacts: Vec<(String, i64)>,
        /// Sampled on the first listing call, before this run has published
        /// anything of its own.
        at_first_listing: Arc<std::sync::Mutex<Option<JobCounters>>>,
        /// Sampled on the way in to the second page, once the first page has
        /// been fully accounted for.
        before_second_page: Arc<std::sync::Mutex<Option<JobCounters>>>,
    }

    #[async_trait::async_trait]
    impl crate::services::source_registry::SourceRegistry for EnumeratingSource {
        async fn ping(
            &self,
        ) -> Result<bool, crate::services::artifactory_client::ArtifactoryError> {
            Ok(true)
        }
        async fn get_version(
            &self,
        ) -> Result<
            crate::services::artifactory_client::SystemVersionResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            unimplemented!("not called by process_job")
        }
        async fn list_repositories(
            &self,
        ) -> Result<
            Vec<crate::services::artifactory_client::RepositoryListItem>,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(vec![mk_source_repo(&self.repo_key, "LOCAL", "Generic")])
        }
        async fn list_artifacts(
            &self,
            repo_key: &str,
            offset: i64,
            limit: i64,
        ) -> Result<
            crate::services::artifactory_client::AqlResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            let sampled = read_job_counters(&self.pool, self.job_id).await;
            let slot = if offset == 0 {
                &self.at_first_listing
            } else {
                &self.before_second_page
            };
            {
                let mut guard = slot.lock().expect("sample slot");
                if guard.is_none() {
                    *guard = Some(sampled);
                }
            }

            Ok(mock_artifact_page(&self.artifacts, repo_key, offset, limit))
        }
        async fn download_artifact(
            &self,
            _repo_key: &str,
            path: &str,
        ) -> Result<bytes::Bytes, crate::services::artifactory_client::ArtifactoryError> {
            // Bodies match the sizes advertised by the listing.
            Ok(mock_artifact_body(&self.artifacts, path))
        }
        async fn get_properties(
            &self,
            _repo_key: &str,
            _path: &str,
        ) -> Result<
            crate::services::artifactory_client::PropertiesResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(crate::services::artifactory_client::PropertiesResponse {
                properties: None,
                uri: None,
            })
        }
        fn source_type(&self) -> &'static str {
            "enumerating-mock"
        }
        fn origin_base_url(&self) -> Option<String> {
            // Matches the source_connections.url `seed_single_repo_job`
            // writes, so origin assertions can pin the recorded upstream.
            Some("http://source.local".to_string())
        }
    }

    /// Drive `process_job` for `job_id` against `source` with `config`.
    ///
    /// Shared by the fixtures below so every one of them enters production
    /// code the same way `spawn_migration_worker` does.
    async fn run_job_with_source(
        pool: &sqlx::PgPool,
        job_id: Uuid,
        source: Arc<dyn crate::services::source_registry::SourceRegistry>,
        config: WorkerConfig,
    ) {
        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let worker = MigrationWorker::new(pool.clone(), registry, config, CancellationToken::new());

        worker
            .process_job(job_id, source, ConflictResolution::Skip, None)
            .await
            .expect("migration job must not fail");
    }

    /// The samples an [`EnumeratingSource`] collected during a run.
    struct RunSamples {
        at_first_listing: Option<JobCounters>,
        before_second_page: Option<JobCounters>,
    }

    /// Run `job_id` to completion over `artifacts` and return what the job row
    /// looked like at the two sampling points.
    async fn run_enumerating_job(
        pool: &sqlx::PgPool,
        job_id: Uuid,
        repo_key: &str,
        artifacts: &[(&str, i64)],
        config: WorkerConfig,
    ) -> RunSamples {
        let source = Arc::new(EnumeratingSource {
            pool: pool.clone(),
            job_id,
            repo_key: repo_key.to_string(),
            artifacts: artifacts
                .iter()
                .map(|(name, size)| ((*name).to_string(), *size))
                .collect(),
            at_first_listing: Arc::new(std::sync::Mutex::new(None)),
            before_second_page: Arc::new(std::sync::Mutex::new(None)),
        });

        run_job_with_source(pool, job_id, source.clone(), config).await;

        let at_first_listing = *source.at_first_listing.lock().expect("first sample");
        let before_second_page = *source.before_second_page.lock().expect("second sample");
        RunSamples {
            at_first_listing,
            before_second_page,
        }
    }

    // Existing progress and rerun fixtures intentionally reuse their seeded
    // target. Approve once per job so a resume still sees the original grant.
    async fn approve_test_destination(pool: &sqlx::PgPool, job: Uuid, key: &str) {
        use crate::services::migration_service::destination_states;
        let keys = [key.to_owned()];
        let rows = destination_states(pool, &keys, &keys).await.unwrap();
        sqlx::query(
            "UPDATE migration_jobs SET config = jsonb_set(config, '{approved_destinations}', \
             jsonb_build_object($2::text, $3::text)) WHERE id = $1",
        )
        .bind(job)
        .bind(key)
        .bind(&rows[0].fingerprint)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn legacy_job_requires_review_before_reuse_7615() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (key, conn, job) = seed_single_repo_job(&pool, "legacy-7615").await;
        let tmp = tempfile::tempdir().unwrap();
        let id = seed_destination_repo(&pool, &key, tmp.path()).await;
        let source = Arc::new(EnumeratingSource {
            pool: pool.clone(),
            job_id: job,
            repo_key: key,
            artifacts: vec![("unapproved.tar.gz".into(), 4)],
            at_first_listing: Arc::new(std::sync::Mutex::new(None)),
            before_second_page: Arc::new(std::sync::Mutex::new(None)),
        });
        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let worker = MigrationWorker::new(
            pool.clone(),
            registry,
            WorkerConfig::default(),
            CancellationToken::new(),
        );
        let result = worker
            .process_job(job, source.clone(), ConflictResolution::Skip, None)
            .await;
        assert!(matches!(result, Err(MigrationError::ConfigError(_))));
        assert!(source.at_first_listing.lock().unwrap().is_none());
        assert!(std::fs::read_dir(tmp.path()).unwrap().next().is_none());
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 0);
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        cleanup_single_repo_job(&pool, job, conn).await;
    }

    /// Create the destination repository row a non-dry run needs, backed by
    /// `dir` so storage resolution succeeds, and return its id.
    async fn seed_destination_repo(
        pool: &sqlx::PgPool,
        repo_key: &str,
        dir: &std::path::Path,
    ) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO repositories (key, name, storage_path, repo_type, format, is_public) \
             VALUES ($1, $1, $2, 'local', 'generic'::repository_format, true) RETURNING id",
        )
        .bind(repo_key)
        .bind(dir.to_str().expect("utf-8 tempdir"))
        .fetch_one(pool)
        .await
        .expect("seed destination repository")
    }

    /// A migration job is measured against the totals the worker enumerates,
    /// not against the zero its row was created with (issue #3378). The source
    /// pages, and the mock reads the job row on its way in to the second page,
    /// so this also pins that the denominator is republished per page rather
    /// than written once the run is over.
    ///
    /// Fails-before: `total_items` was only ever written by
    /// `add_migration_items` and `save_assessment`, and the worker calls
    /// neither — it inserts every row through its own `add_migration_item` —
    /// so the mid-run read, the finished row, and the reported percentage were
    /// all 0 for the whole life of the job.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_process_job_publishes_discovered_totals_3378() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // Three artifacts over two pages at a batch size of 2: a full page
        // that keeps pagination going, then a short one that ends it.
        const PAGE_ONE_BYTES: i64 = 4 + 8;
        const ALL_BYTES: i64 = PAGE_ONE_BYTES + 15;

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "totals-3378").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        seed_destination_repo(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;

        let samples = run_enumerating_job(
            &pool,
            job_id,
            &repo_key,
            &[("one.tar.gz", 4), ("two.tar.gz", 8), ("three.tar.gz", 15)],
            WorkerConfig {
                batch_size: 2,
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        // The first page is fully accounted for by now, so this is the
        // denominator the UI would be showing mid-run.
        let mid_run = samples
            .before_second_page
            .expect("the second page must have been requested");
        assert_eq!(
            (mid_run.total_items, mid_run.total_bytes),
            (2, PAGE_ONE_BYTES),
            "the first page's totals must be published before the next page is fetched"
        );

        let finished = read_job_counters(&pool, job_id).await;
        assert_eq!(
            (finished.total_items, finished.total_bytes),
            (3, ALL_BYTES),
            "every enumerated artifact must be counted toward the job's totals"
        );
        assert_eq!(
            (
                finished.completed_items,
                finished.failed_items,
                finished.skipped_items
            ),
            (3, 0, 0)
        );
        let status = read_job_status(&pool, job_id).await;
        assert!(
            (finished.reported_percent(&status) - 100.0).abs() < f64::EPSILON,
            "a finished job must report 100%, not 0% against a zero total: \
             {finished:?} in status {status}"
        );

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// #4050: an artifact landed by a migration job must record WHERE it came
    /// from — kind `migration`, the destination repository, and the source
    /// system's base URL — not look like a hosted upload into the
    /// destination. Runs a real job end-to-end against the enumerating mock.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_migrated_artifacts_carry_migration_origin_4050() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "origin-4050").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_id = seed_destination_repo(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;

        let _ = run_enumerating_job(
            &pool,
            job_id,
            &repo_key,
            &[("one.tar.gz", 4)],
            WorkerConfig {
                batch_size: 10,
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        let origin: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT origin FROM artifacts WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_optional(&pool)
                .await
                .expect("read migrated artifact origin")
                .flatten();

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;

        let doc = origin.expect("a migrated artifact must carry an origin");
        assert_eq!(doc["kind"], "migration", "origin: {doc}");
        assert_eq!(doc["repository_key"], repo_key, "origin: {doc}");
        assert_eq!(
            doc["upstream_url"], "http://source.local",
            "origin must name the source system the bytes came from: {doc}"
        );
    }

    /// Issue #3378 says the stall is also seen "for dry-run executions", and
    /// publishing the totals alone does not fix that: a dry run reports every
    /// artifact through the in-memory counters and `continue`s before the only
    /// per-artifact `update_job_progress`, so the job row's numerator stays at
    /// the zero it was created with. `N/0 at 0%` simply becomes `0/N at 0%`.
    ///
    /// Fails-before (with only the totals published): `completed_items` is 0
    /// and the reported share is 0.0 on a job that reported three of three
    /// artifacts as transferable.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_process_job_dry_run_reports_real_progress_3378() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "dryprog-3378").await;
        // No destination repository on purpose: a dry run must not need one.

        run_enumerating_job(
            &pool,
            job_id,
            &repo_key,
            &[("one.tar.gz", 4), ("two.tar.gz", 8), ("three.tar.gz", 15)],
            WorkerConfig {
                dry_run: true,
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        let finished = read_job_counters(&pool, job_id).await;
        let status = read_job_status(&pool, job_id).await;
        assert_eq!(
            (finished.total_items, finished.total_bytes),
            (3, 27),
            "a dry run still enumerates, so it still has a denominator"
        );
        assert_eq!(
            finished.completed_items, 3,
            "a dry run's 'would transfer' count must reach the job row, not just \
             the in-memory counters: {finished:?}"
        );
        assert!(
            (finished.reported_percent(&status) - 100.0).abs() < f64::EPSILON,
            "a finished dry run must not report 0% against a full denominator: \
             {finished:?} in status {status}"
        );

        let items: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM migration_items WHERE job_id = $1")
                .bind(job_id)
                .fetch_one(&pool)
                .await
                .expect("item count");
        assert_eq!(items, 0, "a dry run must still write no migration_items");

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// A dry run under `conflict_resolution: skip` previews the delta a real
    /// run would move: an artifact the destination already holds is skipped,
    /// not counted as one it would transfer (#6196).
    ///
    /// Fails-before: the dry-run branch ran ahead of the duplicate check, so
    /// all three artifacts came back as completed (27 bytes) and none skipped.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_process_job_dry_run_skips_existing_artifacts_6196() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "drydup-6196").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_id = seed_destination_repo(&pool, &repo_key, tmp.path()).await;

        // `two.tar.gz` is already in the destination.
        sqlx::query(
            "INSERT INTO artifacts \
               (repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key) \
             VALUES ($1, 'pkg/1.0/two.tar.gz', 'two.tar.gz', 8, $2, 'application/octet-stream', $3)",
        )
        .bind(repo_id)
        .bind(format!("{:064x}", 2))
        .bind(format!("{repo_key}/pkg/1.0/two.tar.gz"))
        .execute(&pool)
        .await
        .expect("seed pre-existing artifact");

        run_enumerating_job(
            &pool,
            job_id,
            &repo_key,
            &[("one.tar.gz", 4), ("two.tar.gz", 8), ("three.tar.gz", 15)],
            WorkerConfig {
                dry_run: true,
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        let finished = read_job_counters(&pool, job_id).await;
        assert_eq!(
            (
                finished.completed_items,
                finished.skipped_items,
                finished.transferred_bytes
            ),
            (2, 1, 19),
            "a dry run must count the artifact already in the destination as \
             skipped and leave its bytes out of the estimate: {finished:?}"
        );
        assert_eq!(finished.total_items, 3);

        let items: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM migration_items WHERE job_id = $1")
                .bind(job_id)
                .fetch_one(&pool)
                .await
                .expect("item count");
        assert_eq!(items, 0, "a dry run must still write no migration_items");
        let artifacts: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("artifact count");
        assert_eq!(artifacts, 1, "a dry run must not write artifacts");

        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// The same gap on the duplicate arm: re-running a migration over content
    /// that is already in the destination skips every artifact, and every skip
    /// `continue`s before the per-artifact progress write. The delta run that
    /// found nothing to do reported `0/N at 0%` (#3378).
    ///
    /// Fails-before (with only the totals published): `skipped_items` is 0 and
    /// the reported share is 0.0 on a completed job.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_process_job_all_duplicates_reports_real_progress_3378() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "dupprog-3378").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_id = seed_destination_repo(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;

        // Everything the source is about to list already exists in the
        // destination, so `check_artifact_duplicate` skips all three.
        for (index, name) in ["one.tar.gz", "two.tar.gz", "three.tar.gz"]
            .into_iter()
            .enumerate()
        {
            sqlx::query(
                "INSERT INTO artifacts \
                   (repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, $3, 1, $4, 'application/octet-stream', $5)",
            )
            .bind(repo_id)
            .bind(format!("pkg/1.0/{name}"))
            .bind(name)
            .bind(format!("{:064x}", index + 1))
            .bind(format!("{repo_key}/pkg/1.0/{name}"))
            .execute(&pool)
            .await
            .expect("seed pre-existing artifact");
        }

        let samples = run_enumerating_job(
            &pool,
            job_id,
            &repo_key,
            &[("one.tar.gz", 4), ("two.tar.gz", 8), ("three.tar.gz", 15)],
            WorkerConfig {
                // Two pages, so the mock samples the row mid-run.
                batch_size: 2,
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        // The duplicate arm `continue`s before the per-artifact progress
        // write, so publishing the numerator only at the end of the run left a
        // re-run that had nothing left to do reading `0/N` at 0% for its whole
        // running life (#3510).
        let mid_run = samples
            .before_second_page
            .expect("the second page must have been requested");
        assert_eq!(
            (mid_run.total_items, mid_run.skipped_items),
            (2, 2),
            "a running all-duplicate re-run must report the page it has already \
             skipped: {mid_run:?}"
        );

        let finished = read_job_counters(&pool, job_id).await;
        let status = read_job_status(&pool, job_id).await;
        assert_eq!(
            finished.total_items, 3,
            "duplicates are enumerated, so they belong in the denominator"
        );
        assert_eq!(
            finished.skipped_items, 3,
            "an all-duplicate run's skips must reach the job row, not just the \
             in-memory counters: {finished:?}"
        );
        assert!(
            (finished.reported_percent(&status) - 100.0).abs() < f64::EPSILON,
            "a run that found nothing left to do is finished, not 0%: \
             {finished:?} in status {status}"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// The third skip arm: an item an earlier pass of the SAME job already
    /// completed. `is_item_already_completed` counts it and `continue`s before
    /// the per-artifact progress write, so a resumed run that finds every item
    /// already done reported `0/N` at 0% for the same reason a dry run did
    /// (#3378).
    ///
    /// Fails-before (with only the totals published): `skipped_items` is 0 and
    /// the reported share is 0.0 on a completed job.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_process_job_all_items_already_completed_reports_real_progress_3378() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "doneprog-3378").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        seed_destination_repo(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;

        // The rows an earlier pass of this job left behind. Nothing else about
        // the destination changes, so the duplicate check cannot be what skips.
        for name in ["one.tar.gz", "two.tar.gz", "three.tar.gz"] {
            sqlx::query(
                "INSERT INTO migration_items (job_id, item_type, source_path, status) \
                 VALUES ($1, 'artifact', $2, 'completed')",
            )
            .bind(job_id)
            .bind(format!("{repo_key}/pkg/1.0/{name}"))
            .execute(&pool)
            .await
            .expect("seed completed migration item");
        }

        run_enumerating_job(
            &pool,
            job_id,
            &repo_key,
            &[("one.tar.gz", 4), ("two.tar.gz", 8), ("three.tar.gz", 15)],
            WorkerConfig {
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        let finished = read_job_counters(&pool, job_id).await;
        let status = read_job_status(&pool, job_id).await;
        assert_eq!(
            finished.total_items, 3,
            "already-completed items are enumerated, so they belong in the denominator"
        );
        assert_eq!(
            finished.skipped_items, 3,
            "a resumed run whose items were all already done must say so on the \
             job row, not just in the in-memory counters: {finished:?}"
        );
        assert!(
            (finished.reported_percent(&status) - 100.0).abs() < f64::EPSILON,
            "a resumed run with nothing left to do is finished, not 0%: \
             {finished:?} in status {status}"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// A resumed run must not republish #3378's own symptom on its way back
    /// up. `process_job` used to clear the totals to `(0, 0)` before the first
    /// source listing, while the row still carried the `completed_items` of
    /// the pass that was paused — so every resume showed a literal
    /// "73/0 items, 0%" for as long as the first page fetch took, which under
    /// #3380's now-reachable pause/resume is the normal path rather than a
    /// corner.
    ///
    /// Fails-before: the sample taken on the first listing call reads
    /// `(0, 0)` with a non-zero numerator.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_process_job_resume_does_not_republish_a_zero_denominator_3378() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "resume-3378").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        seed_destination_repo(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;

        // The row an interrupted pass leaves behind: a denominator from the
        // work it enumerated and a numerator from the work it did.
        sqlx::query(
            "UPDATE migration_jobs \
             SET total_items = 1500, total_bytes = 15000, completed_items = 73 WHERE id = $1",
        )
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("stage a paused job row");

        let samples = run_enumerating_job(
            &pool,
            job_id,
            &repo_key,
            &[("one.tar.gz", 4), ("two.tar.gz", 8)],
            WorkerConfig {
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        let on_resume = samples
            .at_first_listing
            .expect("the source must have been listed");
        assert_eq!(
            on_resume.completed_items, 73,
            "the fixture's numerator must survive to the sampling point"
        );
        assert_ne!(
            on_resume.total_items, 0,
            "a resume must not republish a zero denominator against work already \
             done — that is exactly the '73/0 items, 0%' of #3378: {on_resume:?}"
        );
        assert_eq!(
            (on_resume.total_items, on_resume.total_bytes),
            (1500, 15000),
            "until this run has enumerated a page, the previous figures stand"
        );

        // And the run still ends owning the totals: the stale 1500 is gone.
        let finished = read_job_counters(&pool, job_id).await;
        assert_eq!(
            (finished.total_items, finished.total_bytes),
            (2, 12),
            "the run must overwrite the totals it inherited: {finished:?}"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    // -----------------------------------------------------------------------
    // #3510: a run's per-run figures must not overwrite the job row's record
    // of what earlier passes of the same job really did (DB-gated via try_pool)
    // -----------------------------------------------------------------------

    /// Mock source that lets a run do real work and *then* interrupts it, so a
    /// test can assert on figures production code wrote rather than on figures
    /// its own fixture wrote.
    ///
    /// `pause_after_downloads` flips the job row to `paused` from inside the
    /// Nth artifact download — the operator pressing pause while a transfer is
    /// in flight. `pause_on_listing` flips it from inside the first listing,
    /// so the run is interrupted before it has accounted for a single
    /// artifact, which is the state a resumed run is in when it publishes the
    /// counters that restarted at zero.
    struct PausingSource {
        pool: sqlx::PgPool,
        job_id: Uuid,
        repo_key: String,
        artifacts: Vec<(String, i64)>,
        pause_after_downloads: Option<usize>,
        pause_on_listing: bool,
        downloads: std::sync::atomic::AtomicUsize,
        /// Every call the worker made into the source, so a test can assert a
        /// run never started at all.
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl PausingSource {
        fn new(
            pool: &sqlx::PgPool,
            job_id: Uuid,
            repo_key: &str,
            artifacts: &[(&str, i64)],
            pause_after_downloads: Option<usize>,
            pause_on_listing: bool,
        ) -> Self {
            Self {
                pool: pool.clone(),
                job_id,
                repo_key: repo_key.to_string(),
                artifacts: artifacts
                    .iter()
                    .map(|(name, size)| ((*name).to_string(), *size))
                    .collect(),
                pause_after_downloads,
                pause_on_listing,
                downloads: std::sync::atomic::AtomicUsize::new(0),
                calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }
        }

        /// Share the call counter with the test.
        fn watching(mut self, calls: Arc<std::sync::atomic::AtomicUsize>) -> Self {
            self.calls = calls;
            self
        }

        fn record_call(&self) {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        /// What `POST /migrations/{id}/pause` writes.
        async fn pause_the_job(&self) {
            sqlx::query("UPDATE migration_jobs SET status = 'paused' WHERE id = $1")
                .bind(self.job_id)
                .execute(&self.pool)
                .await
                .expect("pause the job mid-run");
        }
    }

    #[async_trait::async_trait]
    impl crate::services::source_registry::SourceRegistry for PausingSource {
        async fn ping(
            &self,
        ) -> Result<bool, crate::services::artifactory_client::ArtifactoryError> {
            Ok(true)
        }
        async fn get_version(
            &self,
        ) -> Result<
            crate::services::artifactory_client::SystemVersionResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            unimplemented!("not called by process_job")
        }
        async fn list_repositories(
            &self,
        ) -> Result<
            Vec<crate::services::artifactory_client::RepositoryListItem>,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            self.record_call();
            Ok(vec![mk_source_repo(&self.repo_key, "LOCAL", "Generic")])
        }
        async fn list_artifacts(
            &self,
            repo_key: &str,
            offset: i64,
            limit: i64,
        ) -> Result<
            crate::services::artifactory_client::AqlResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            self.record_call();
            let page = mock_artifact_page(&self.artifacts, repo_key, offset, limit);
            if self.pause_on_listing {
                self.pause_the_job().await;
            }
            Ok(page)
        }
        async fn download_artifact(
            &self,
            _repo_key: &str,
            path: &str,
        ) -> Result<bytes::Bytes, crate::services::artifactory_client::ArtifactoryError> {
            self.record_call();
            let served = self
                .downloads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            if self.pause_after_downloads == Some(served) {
                self.pause_the_job().await;
            }
            Ok(mock_artifact_body(&self.artifacts, path))
        }
        async fn get_properties(
            &self,
            _repo_key: &str,
            _path: &str,
        ) -> Result<
            crate::services::artifactory_client::PropertiesResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            self.record_call();
            Ok(crate::services::artifactory_client::PropertiesResponse {
                properties: None,
                uri: None,
            })
        }
        fn source_type(&self) -> &'static str {
            "pausing-mock"
        }
    }

    /// A resumed run that is interrupted before it has re-classified anything
    /// must not erase what the pass before it did.
    ///
    /// `process_job` restarts its counters at zero on every entry while the
    /// job row's do not, and #3445 added a `flush_job_counters` on the
    /// interruption exits that published those counters *absolutely*. A job
    /// paused, resumed and paused again therefore had `completed_items` and
    /// `transferred_bytes` rewritten to zero — while the transfers they
    /// described were still recorded in `migration_items` and still present in
    /// the destination, and while the guarded `total_items` held. The row read
    /// `0/4`, and because `generate_report` takes
    /// `summary.total_bytes_transferred` straight off it, the job's migration
    /// report claimed nothing had moved.
    ///
    /// Every figure this asserts on was written by production code: pass one
    /// transfers two artifacts for real and the per-artifact progress write
    /// puts them on the row. The only thing the fixture writes between the two
    /// passes is `status = 'running'`, which is exactly what
    /// `resume_migration` does before it spawns the worker.
    ///
    /// Fails-before: `completed_items` 2 -> 0 and `transferred_bytes` 12 -> 0
    /// across the resumed pass.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_interrupted_resume_does_not_erase_the_inherited_row_3510() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "clobber-3510").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        seed_destination_repo(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;

        let artifacts: [(&str, i64); 4] = [
            ("one.tar.gz", 4),
            ("two.tar.gz", 8),
            ("three.tar.gz", 15),
            ("four.tar.gz", 16),
        ];
        let config = || WorkerConfig {
            throttle_delay_ms: 0,
            ..WorkerConfig::default()
        };

        // Pass one: two artifacts move, then the operator pauses.
        run_job_with_source(
            &pool,
            job_id,
            Arc::new(PausingSource::new(
                &pool,
                job_id,
                &repo_key,
                &artifacts,
                Some(2),
                false,
            )),
            config(),
        )
        .await;

        let after_pause = read_job_counters(&pool, job_id).await;
        assert_eq!(read_job_status(&pool, job_id).await, "paused");
        assert_eq!(
            (after_pause.completed_items, after_pause.transferred_bytes),
            (2, 12),
            "the interrupted pass must leave the two transfers it made on the \
             row: {after_pause:?}"
        );

        // The operator resumes. This is the one write the fixture makes, and
        // it is the write `resume_migration` makes before spawning the worker.
        sqlx::query("UPDATE migration_jobs SET status = 'running' WHERE id = $1")
            .bind(job_id)
            .execute(&pool)
            .await
            .expect("resume the job");

        // Pass two is stopped before it accounts for a single artifact, so its
        // counters are all still zero when it publishes them on the way out.
        run_job_with_source(
            &pool,
            job_id,
            Arc::new(PausingSource::new(
                &pool, job_id, &repo_key, &artifacts, None, true,
            )),
            config(),
        )
        .await;

        let after_resume = read_job_counters(&pool, job_id).await;
        assert_eq!(read_job_status(&pool, job_id).await, "paused");
        assert_eq!(
            after_resume.completed_items, after_pause.completed_items,
            "a pass that re-classified nothing must not publish its empty \
             counters over the row: {after_resume:?}"
        );
        assert_eq!(
            after_resume.transferred_bytes, after_pause.transferred_bytes,
            "the bytes `generate_report` reports as transferred must not be \
             reset by a pass that transferred nothing: {after_resume:?}"
        );

        // The durable per-item record and the job row still agree.
        let completed_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM migration_items WHERE job_id = $1 AND status = 'completed'",
        )
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .expect("count completed items");
        assert_eq!(
            completed_rows, after_resume.completed_items as i64,
            "the job row must still agree with the migration_items it has"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// A *running* dry run must show real progress, not only the row it leaves
    /// behind.
    ///
    /// Every artifact of a dry run `continue`s before the only per-artifact
    /// progress write, so #3445 published the numerator once, at the end of
    /// the run. The denominator went out per page, so for its whole running
    /// life the job read `0/N` at 0% and then jumped straight to `N/N` — the
    /// CHANGELOG entry claiming a running dry run no longer reports `0/N` was
    /// true only of the final row (#3510).
    ///
    /// The mock samples the job row on its way in to the second page, which is
    /// what a client polling mid-run would have seen once the first page was
    /// fully accounted for.
    ///
    /// Fails-before: `completed_items` is 0 at the mid-run sample against a
    /// denominator of 2.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_running_dry_run_publishes_its_numerator_per_page_3510() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "dryflow-3510").await;
        // No destination repository on purpose: a dry run must not need one.

        let samples = run_enumerating_job(
            &pool,
            job_id,
            &repo_key,
            &[("one.tar.gz", 4), ("two.tar.gz", 8), ("three.tar.gz", 15)],
            WorkerConfig {
                dry_run: true,
                batch_size: 2,
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        let mid_run = samples
            .before_second_page
            .expect("the second page must have been requested");
        assert_eq!(
            (mid_run.total_items, mid_run.completed_items),
            (2, 2),
            "a running dry run must report the page it has already reported on, \
             not 0 against it: {mid_run:?}"
        );
        assert!(
            mid_run.reported_percent("running") > 0.0,
            "a dry run half way through its source must not read 0%: {mid_run:?}"
        );

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// The worker must not run a job the operator has already stopped.
    ///
    /// `start_migration` sets `running` and then spawns a detached task, so a
    /// cancel can land before that task is scheduled. `process_job` opened with
    /// an unguarded `update_job_status(Running)` which put the row back to
    /// `running`; `finalize_job_status`'s `WHERE status NOT IN
    /// ('paused','cancelled')` guard then had nothing to protect and stamped
    /// the job `completed` — after the run had migrated every artifact of a
    /// migration the operator cancelled and got a `200 OK` for (#3510).
    ///
    /// The load-bearing assertion is that the source was never contacted: it
    /// cannot be satisfied by the fixture, and it is what shows the run
    /// stopped rather than merely ended up with the right status.
    ///
    /// Fails-before: `calls` is 1 (provisioning lists the source repositories)
    /// and the job row reads `completed`.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_process_job_does_not_revive_a_job_the_operator_stopped_3510() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "cancelrace-3510").await;

        // Exactly what `cancel_migration` writes, landing while the spawned
        // worker task was still waiting to be scheduled.
        sqlx::query(
            "UPDATE migration_jobs SET status = 'cancelled', finished_at = NOW() WHERE id = $1",
        )
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("cancel the job");

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        run_job_with_source(
            &pool,
            job_id,
            Arc::new(
                PausingSource::new(&pool, job_id, &repo_key, &[("one.tar.gz", 4)], None, false)
                    .watching(calls.clone()),
            ),
            WorkerConfig {
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a cancelled job must not be enumerated: the worker contacted the \
             source anyway"
        );
        assert_eq!(
            read_job_status(&pool, job_id).await,
            "cancelled",
            "the worker must not walk a cancelled job back to running and then \
             finalize it"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    #[test]
    fn test_resolve_repos_unsupported_repo_does_not_block_subsequent_repos() {
        // Mixed batch: 1 valid + 1 unsupported + 1 missing. All three
        // should reach their respective buckets; the unsupported one
        // must not short-circuit the loop.
        let source = vec![
            mk_source_repo("maven-releases", "LOCAL", "Maven"),
            mk_source_repo("weird-repo", "BOGUS_TYPE", "Maven"),
        ];
        let requested = vec![
            "maven-releases".to_string(),
            "weird-repo".to_string(),
            "missing-repo".to_string(),
        ];
        let plan = resolve_repos_for_provisioning(&requested, &source);
        assert_eq!(plan.resolved.len(), 1);
        assert_eq!(plan.resolved[0].target_key, "maven-releases");
        assert_eq!(plan.missing, vec!["missing-repo".to_string()]);
        assert_eq!(plan.unsupported.len(), 1);
        assert_eq!(plan.unsupported[0].repo_key, "weird-repo");
    }

    // -----------------------------------------------------------------------
    // PR #1512 review fixes -- streaming + verify-before-write
    // -----------------------------------------------------------------------

    /// Hashing parity: feeding the same bytes through the chunked
    /// streaming path (one `update` per chunk) must yield the exact same
    /// hex digest as `compute_dual_checksums` on a single buffer. This is
    /// the invariant `transfer_artifact` relies on -- if the digests
    /// diverged between code paths, every checksum verification would
    /// fail.
    #[test]
    fn test_chunked_hashing_matches_buffered_compute_dual_checksums() {
        // Sample sizes: 1 MiB, 8 MiB, and a non-power-of-two off-by-one
        // case (1 MiB + 17 bytes) that catches "block boundary" bugs in
        // chunked hashers.
        let sizes = [1024 * 1024, 8 * 1024 * 1024, 1024 * 1024 + 17];

        for &size in &sizes {
            // Deterministic non-zero payload.
            let mut payload = Vec::with_capacity(size);
            let mut x: u32 = 0xDEAD_BEEF;
            for _ in 0..size {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                payload.push((x >> 16) as u8);
            }

            let (buffered_sha256, buffered_sha1) = compute_dual_checksums(&payload);

            // Now hash the same payload as if it were arriving in
            // arbitrary-size chunks (mirror what `transfer_artifact` does
            // on each iteration of its `stream.next()` loop).
            let mut sha256 = Sha256::new();
            let mut sha1 = Sha1::new();
            for chunk in payload.chunks(13 * 1024 + 7) {
                sha256.update(chunk);
                sha1.update(chunk);
            }
            let chunked_sha256 = hex::encode(sha256.finalize());
            let chunked_sha1 = hex::encode(sha1.finalize());

            assert_eq!(
                chunked_sha256, buffered_sha256,
                "sha256 parity broken at size {}",
                size
            );
            assert_eq!(
                chunked_sha1, buffered_sha1,
                "sha1 parity broken at size {}",
                size
            );
        }
    }

    /// End-to-end-ish test for the verify-before-write ordering fix.
    /// Runs `transfer_artifact` against a mock source that emits a known
    /// payload AND advertises a deliberately wrong sha256. The recording
    /// storage backend must observe ZERO `put_stream` / `put_file` calls
    /// because the worker should bail out at the checksum-verify step
    /// BEFORE handing the temp file to storage. Pre-fix, the corrupted
    /// body was committed to storage and an `artifacts` row was inserted,
    /// and only THEN was the mismatch detected by `finalize_transfer`.
    ///
    /// DB-gated via `try_pool` so it skips cleanly when `DATABASE_URL`
    /// is not set.
    #[tokio::test]
    async fn test_transfer_artifact_rejects_mismatch_without_writing_storage() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::artifactory_client::ArtifactoryError;
        use crate::services::source_registry::ArtifactByteStream;
        use crate::services::source_registry::SourceRegistry;
        use async_trait::async_trait;
        use bytes::Bytes;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        struct ChunkedMockSource;

        #[async_trait]
        impl SourceRegistry for ChunkedMockSource {
            async fn ping(&self) -> Result<bool, ArtifactoryError> {
                Ok(true)
            }
            async fn get_version(
                &self,
            ) -> Result<crate::services::artifactory_client::SystemVersionResponse, ArtifactoryError>
            {
                unimplemented!()
            }
            async fn list_repositories(
                &self,
            ) -> Result<
                Vec<crate::services::artifactory_client::RepositoryListItem>,
                ArtifactoryError,
            > {
                Ok(vec![])
            }
            async fn list_artifacts(
                &self,
                _repo_key: &str,
                _offset: i64,
                _limit: i64,
            ) -> Result<crate::services::artifactory_client::AqlResponse, ArtifactoryError>
            {
                unimplemented!()
            }
            async fn download_artifact(
                &self,
                _repo_key: &str,
                _path: &str,
            ) -> Result<Bytes, ArtifactoryError> {
                Ok(Bytes::from_static(b"some payload here"))
            }
            async fn download_artifact_stream(
                &self,
                _repo_key: &str,
                _path: &str,
            ) -> Result<ArtifactByteStream, ArtifactoryError> {
                // Emit a known multi-chunk stream so the worker has to
                // accumulate hashes across iterations.
                let chunks: Vec<Result<Bytes, ArtifactoryError>> = vec![
                    Ok(Bytes::from_static(b"hello ")),
                    Ok(Bytes::from_static(b"world ")),
                    Ok(Bytes::from_static(b"payload!")),
                ];
                Ok(Box::pin(futures::stream::iter(chunks)))
            }
            async fn get_properties(
                &self,
                _repo_key: &str,
                _path: &str,
            ) -> Result<crate::services::artifactory_client::PropertiesResponse, ArtifactoryError>
            {
                Ok(crate::services::artifactory_client::PropertiesResponse {
                    properties: None,
                    uri: None,
                })
            }
            fn source_type(&self) -> &'static str {
                "mock"
            }
        }

        /// Counts how many times the storage was asked to commit bytes.
        struct CountingStorage {
            put_stream_calls: Arc<AtomicUsize>,
            put_file_calls: Arc<AtomicUsize>,
            put_calls: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl StorageBackend for CountingStorage {
            async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
                self.put_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
                Ok(Bytes::new())
            }
            async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
                Ok(false)
            }
            async fn delete(&self, _key: &str) -> crate::error::Result<()> {
                Ok(())
            }
            async fn put_file(
                &self,
                _key: &str,
                _path: &std::path::Path,
            ) -> crate::error::Result<()> {
                self.put_file_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn put_stream(
                &self,
                _key: &str,
                _stream: futures::stream::BoxStream<'static, crate::error::Result<Bytes>>,
            ) -> crate::error::Result<crate::storage::PutStreamResult> {
                self.put_stream_calls.fetch_add(1, Ordering::SeqCst);
                Ok(crate::storage::PutStreamResult {
                    checksum_sha256: String::new(),
                    bytes_written: 0,
                })
            }
        }

        let put_stream_calls = Arc::new(AtomicUsize::new(0));
        let put_file_calls = Arc::new(AtomicUsize::new(0));
        let put_calls = Arc::new(AtomicUsize::new(0));

        let storage = Arc::new(CountingStorage {
            put_stream_calls: put_stream_calls.clone(),
            put_file_calls: put_file_calls.clone(),
            put_calls: put_calls.clone(),
        });

        // transfer_artifact takes the per-repo storage directly (#1420); the
        // worker's registry is unused on this path, so wrap the counting mock
        // in a single-backend registry just to satisfy the constructor.
        let mut backends = std::collections::HashMap::new();
        backends.insert(
            "filesystem".to_string(),
            storage.clone() as Arc<dyn StorageBackend>,
        );
        let registry = Arc::new(StorageRegistry::new(backends, "filesystem".to_string()));
        let worker = MigrationWorker::new(
            pool.clone(),
            registry,
            WorkerConfig {
                verify_checksums: true,
                dry_run: false,
                ..WorkerConfig::default()
            },
            CancellationToken::new(),
        );

        // Advertised sha256 deliberately wrong. The real sha256 of
        // "hello world payload!" is what the worker will compute; we set
        // expected to something else so verify_expected_checksums returns
        // Some(mismatch).
        let expected = ExpectedChecksums {
            sha256: Some("0000000000000000000000000000000000000000000000000000000000000000".into()),
            sha1: None,
        };

        let result = worker
            .transfer_artifact(
                None,
                Arc::new(ChunkedMockSource),
                storage.clone(),
                &RepoKeys {
                    source: "irrelevant-repo".into(),
                    target: "irrelevant-repo".into(),
                },
                "generic",
                "irrelevant/path",
                false,
                &expected,
                None,
            )
            .await;

        // Must fail with ChecksumMismatch, NOT a storage error.
        match result {
            Err(MigrationError::ChecksumMismatch { .. }) => {}
            other => panic!("expected ChecksumMismatch, got {:?}", other),
        }

        // The critical invariant: storage was never asked to commit the
        // bytes. Pre-fix, `put_file` would have been called BEFORE
        // verification.
        assert_eq!(
            put_stream_calls.load(Ordering::SeqCst),
            0,
            "put_stream must not run when checksum mismatches"
        );
        assert_eq!(
            put_file_calls.load(Ordering::SeqCst),
            0,
            "put_file must not run when checksum mismatches"
        );
        assert_eq!(
            put_calls.load(Ordering::SeqCst),
            0,
            "put must not run when checksum mismatches"
        );
    }

    /// Companion to the above: when checksums match, the worker
    /// proceeds to call `put_stream` (NOT `put_file`). The PR review
    /// blocker was that the worker called `put_file`, whose trait
    /// default loaded the whole file into memory. After the fix the
    /// migration path must invoke each backend's streaming primitive.
    #[tokio::test]
    async fn test_transfer_artifact_uses_put_stream_on_happy_path() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::artifactory_client::ArtifactoryError;
        use crate::services::source_registry::ArtifactByteStream;
        use crate::services::source_registry::SourceRegistry;
        use async_trait::async_trait;
        use bytes::Bytes;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        struct ChunkedMockSource;
        #[async_trait]
        impl SourceRegistry for ChunkedMockSource {
            async fn ping(&self) -> Result<bool, ArtifactoryError> {
                Ok(true)
            }
            async fn get_version(
                &self,
            ) -> Result<crate::services::artifactory_client::SystemVersionResponse, ArtifactoryError>
            {
                unimplemented!()
            }
            async fn list_repositories(
                &self,
            ) -> Result<
                Vec<crate::services::artifactory_client::RepositoryListItem>,
                ArtifactoryError,
            > {
                Ok(vec![])
            }
            async fn list_artifacts(
                &self,
                _r: &str,
                _o: i64,
                _l: i64,
            ) -> Result<crate::services::artifactory_client::AqlResponse, ArtifactoryError>
            {
                unimplemented!()
            }
            async fn download_artifact(
                &self,
                _r: &str,
                _p: &str,
            ) -> Result<Bytes, ArtifactoryError> {
                Ok(Bytes::from_static(b"x"))
            }
            async fn download_artifact_stream(
                &self,
                _r: &str,
                _p: &str,
            ) -> Result<ArtifactByteStream, ArtifactoryError> {
                let chunks: Vec<Result<Bytes, ArtifactoryError>> =
                    vec![Ok(Bytes::from_static(b"abc"))];
                Ok(Box::pin(futures::stream::iter(chunks)))
            }
            async fn get_properties(
                &self,
                _r: &str,
                _p: &str,
            ) -> Result<crate::services::artifactory_client::PropertiesResponse, ArtifactoryError>
            {
                Ok(crate::services::artifactory_client::PropertiesResponse {
                    properties: None,
                    uri: None,
                })
            }
            fn source_type(&self) -> &'static str {
                "mock"
            }
        }

        struct CountingStorage {
            put_stream_calls: Arc<AtomicUsize>,
            put_file_calls: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl StorageBackend for CountingStorage {
            async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
                Ok(())
            }
            async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
                Ok(Bytes::new())
            }
            async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
                Ok(false)
            }
            async fn delete(&self, _key: &str) -> crate::error::Result<()> {
                Ok(())
            }
            async fn put_file(
                &self,
                _key: &str,
                _path: &std::path::Path,
            ) -> crate::error::Result<()> {
                self.put_file_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn put_stream(
                &self,
                _key: &str,
                mut stream: futures::stream::BoxStream<'static, crate::error::Result<Bytes>>,
            ) -> crate::error::Result<crate::storage::PutStreamResult> {
                use futures::StreamExt;
                self.put_stream_calls.fetch_add(1, Ordering::SeqCst);
                let mut total = 0u64;
                while let Some(c) = stream.next().await {
                    total += c?.len() as u64;
                }
                Ok(crate::storage::PutStreamResult {
                    checksum_sha256: String::new(),
                    bytes_written: total,
                })
            }
        }

        let put_stream_calls = Arc::new(AtomicUsize::new(0));
        let put_file_calls = Arc::new(AtomicUsize::new(0));
        let storage = Arc::new(CountingStorage {
            put_stream_calls: put_stream_calls.clone(),
            put_file_calls: put_file_calls.clone(),
        });

        // transfer_artifact takes the per-repo storage directly (#1420); wrap
        // the counting mock in a single-backend registry for the constructor.
        let mut backends = std::collections::HashMap::new();
        backends.insert(
            "filesystem".to_string(),
            storage.clone() as Arc<dyn StorageBackend>,
        );
        let registry = Arc::new(StorageRegistry::new(backends, "filesystem".to_string()));
        let worker = MigrationWorker::new(
            pool.clone(),
            registry,
            WorkerConfig {
                verify_checksums: true,
                dry_run: false,
                ..WorkerConfig::default()
            },
            CancellationToken::new(),
        );

        // No expected checksums -> verification passes; worker proceeds
        // through the storage write path.
        let expected = ExpectedChecksums {
            sha256: None,
            sha1: None,
        };

        let _ = worker
            .transfer_artifact(
                None,
                Arc::new(ChunkedMockSource),
                storage.clone(),
                &RepoKeys {
                    source: "irrelevant-repo".into(),
                    target: "irrelevant-repo".into(),
                },
                "generic",
                "irrelevant/path",
                false,
                &expected,
                None,
            )
            .await;

        // The migration path must use put_stream (the streaming upload
        // primitive on each backend). put_file must NOT be invoked, since
        // its trait default in this mock would buffer the whole body.
        assert_eq!(
            put_stream_calls.load(Ordering::SeqCst),
            1,
            "transfer_artifact must call put_stream once on the happy path"
        );
        assert_eq!(
            put_file_calls.load(Ordering::SeqCst),
            0,
            "transfer_artifact must NOT call put_file (would buffer on cloud backends)"
        );
    }

    // -----------------------------------------------------------------------
    // #2457: Docker/OCI source-path classification (pure, no DB)
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_oci_package_type() {
        assert!(is_oci_package_type("docker"));
        assert!(is_oci_package_type("Docker"));
        assert!(is_oci_package_type("oci"));
        assert!(!is_oci_package_type("maven"));
        assert!(!is_oci_package_type("npm"));
        // #3533: every format the oci handler serves takes the OCI path.
        assert!(is_oci_package_type("helm_oci"));
        assert!(!is_oci_package_type("helm"));
    }

    #[test]
    fn test_normalize_digest_segment_accepts_both_forms() {
        let hex = "a".repeat(64);
        assert_eq!(
            normalize_digest_segment(&format!("sha256__{hex}")),
            Some(format!("sha256:{hex}"))
        );
        assert_eq!(
            normalize_digest_segment(&format!("sha256:{hex}")),
            Some(format!("sha256:{hex}"))
        );
    }

    #[test]
    fn test_normalize_digest_segment_rejects_non_digests() {
        assert_eq!(normalize_digest_segment("latest"), None);
        assert_eq!(normalize_digest_segment("sha256__short"), None);
        // Uppercase hex is not a canonical registry digest.
        let upper = "A".repeat(64);
        assert_eq!(normalize_digest_segment(&format!("sha256__{upper}")), None);
        // Wrong length.
        let long = "a".repeat(65);
        assert_eq!(normalize_digest_segment(&format!("sha256:{long}")), None);
        // Non-hex characters.
        let bad = "g".repeat(64);
        assert_eq!(normalize_digest_segment(&format!("sha256__{bad}")), None);
    }

    #[test]
    fn test_classify_artifactory_tag_manifest() {
        assert_eq!(
            classify_oci_source_artifact("hello-world/latest/manifest.json"),
            OciRole::Manifest {
                image: "hello-world".to_string(),
                reference: "latest".to_string(),
            }
        );
        // Nested image namespaces keep every segment.
        assert_eq!(
            classify_oci_source_artifact("org/team/app/v1.2/manifest.json"),
            OciRole::Manifest {
                image: "org/team/app".to_string(),
                reference: "v1.2".to_string(),
            }
        );
    }

    #[test]
    fn test_classify_artifactory_list_manifest_and_child() {
        let hex = "b".repeat(64);
        assert_eq!(
            classify_oci_source_artifact("app/latest/list.manifest.json"),
            OciRole::Manifest {
                image: "app".to_string(),
                reference: "latest".to_string(),
            }
        );
        // Content-addressed child manifest folder => digest reference.
        assert_eq!(
            classify_oci_source_artifact(&format!("app/sha256__{hex}/manifest.json")),
            OciRole::Manifest {
                image: "app".to_string(),
                reference: format!("sha256:{hex}"),
            }
        );
    }

    #[test]
    fn test_classify_artifactory_blob() {
        let hex = "c".repeat(64);
        assert_eq!(
            classify_oci_source_artifact(&format!("app/latest/sha256__{hex}")),
            OciRole::Blob {
                digest: format!("sha256:{hex}"),
            }
        );
    }

    #[test]
    fn test_classify_nexus_manifest_tag_and_digest() {
        let hex = "d".repeat(64);
        assert_eq!(
            classify_oci_source_artifact("v2/myimage/manifests/latest"),
            OciRole::Manifest {
                image: "myimage".to_string(),
                reference: "latest".to_string(),
            }
        );
        assert_eq!(
            classify_oci_source_artifact(&format!("v2/org/app/manifests/sha256:{hex}")),
            OciRole::Manifest {
                image: "org/app".to_string(),
                reference: format!("sha256:{hex}"),
            }
        );
    }

    #[test]
    fn test_classify_nexus_blob() {
        let hex = "e".repeat(64);
        assert_eq!(
            classify_oci_source_artifact(&format!("v2/-/blobs/sha256:{hex}")),
            OciRole::Blob {
                digest: format!("sha256:{hex}"),
            }
        );
        assert_eq!(
            classify_oci_source_artifact(&format!("v2/myimage/blobs/sha256:{hex}")),
            OciRole::Blob {
                digest: format!("sha256:{hex}"),
            }
        );
    }

    #[test]
    fn test_classify_rejects_non_oci_shapes() {
        // Generic files fall through to the generic import path.
        assert_eq!(
            classify_oci_source_artifact("com/example/lib/1.0/lib-1.0.jar"),
            OciRole::NotOci
        );
        // A manifest.json with no image segment is not addressable.
        assert_eq!(
            classify_oci_source_artifact("manifest.json"),
            OciRole::NotOci
        );
        assert_eq!(
            classify_oci_source_artifact("latest/manifest.json"),
            OciRole::NotOci
        );
        // A blobs/ segment whose leaf is not a digest is not a blob.
        assert_eq!(
            classify_oci_source_artifact("v2/app/blobs/notadigest"),
            OciRole::NotOci
        );
        // Empty path.
        assert_eq!(classify_oci_source_artifact(""), OciRole::NotOci);
    }

    // -----------------------------------------------------------------------
    // #2457: OCI-aware import (DB-gated via try_pool)
    // -----------------------------------------------------------------------

    /// Mock source registry that serves a fixed path->bytes map through the
    /// buffered download API (the default stream impl wraps it), mirroring
    /// what Artifactory/Nexus enumerate.
    struct MapSource {
        files: std::collections::HashMap<String, bytes::Bytes>,
    }

    #[async_trait::async_trait]
    impl crate::services::source_registry::SourceRegistry for MapSource {
        async fn ping(
            &self,
        ) -> Result<bool, crate::services::artifactory_client::ArtifactoryError> {
            Ok(true)
        }
        async fn get_version(
            &self,
        ) -> Result<
            crate::services::artifactory_client::SystemVersionResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            unimplemented!()
        }
        async fn list_repositories(
            &self,
        ) -> Result<
            Vec<crate::services::artifactory_client::RepositoryListItem>,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(vec![])
        }
        async fn list_artifacts(
            &self,
            _repo_key: &str,
            _offset: i64,
            _limit: i64,
        ) -> Result<
            crate::services::artifactory_client::AqlResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            unimplemented!()
        }
        async fn download_artifact(
            &self,
            _repo_key: &str,
            path: &str,
        ) -> Result<bytes::Bytes, crate::services::artifactory_client::ArtifactoryError> {
            self.files.get(path).cloned().ok_or_else(|| {
                crate::services::artifactory_client::ArtifactoryError::NotFound(format!(
                    "Artifact not found: {path}"
                ))
            })
        }
        async fn get_properties(
            &self,
            _repo_key: &str,
            _path: &str,
        ) -> Result<
            crate::services::artifactory_client::PropertiesResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(crate::services::artifactory_client::PropertiesResponse {
                properties: None,
                uri: None,
            })
        }
        fn source_type(&self) -> &'static str {
            "mock"
        }
    }

    fn sha256_hex_of(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hex::encode(hasher.finalize())
    }

    /// Build a Docker schema2 image-manifest body over the given config and
    /// layer bytes. Shared by the import tests so the JSON scaffolding lives
    /// in one place.
    fn docker_image_manifest_json(config_bytes: &[u8], layer_bytes: &[u8]) -> String {
        format!(
            "{{\"schemaVersion\":2,\
              \"mediaType\":\"application/vnd.docker.distribution.manifest.v2+json\",\
              \"config\":{{\"mediaType\":\"application/vnd.docker.container.image.v1+json\",\"size\":{},\"digest\":\"sha256:{}\"}},\
              \"layers\":[{{\"mediaType\":\"application/vnd.docker.image.rootfs.diff.tar.gzip\",\"size\":{},\"digest\":\"sha256:{}\"}}]}}",
            config_bytes.len(),
            sha256_hex_of(config_bytes),
            layer_bytes.len(),
            sha256_hex_of(layer_bytes)
        )
    }

    /// Build a worker + filesystem storage rooted in a fresh temp dir and a
    /// repository row pointing at it. Returns everything a #2457 import test
    /// needs.
    async fn setup_repo_for_import(
        pool: &sqlx::PgPool,
        prefix: &str,
        format: &str,
    ) -> (
        MigrationWorker,
        Arc<dyn StorageBackend>,
        tempfile::TempDir,
        Uuid,
        String,
    ) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_id = Uuid::new_v4();
        let repo_key = format!("{prefix}-{}", &repo_id.to_string()[..8]);
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, is_public) \
             VALUES ($1, $2, $2, $3, 'local', $4::repository_format, true)",
        )
        .bind(repo_id)
        .bind(&repo_key)
        .bind(tmp.path().to_str().unwrap())
        .bind(format)
        .execute(pool)
        .await
        .expect("insert repo");

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(tmp.path().to_str().unwrap()),
        );
        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let worker = MigrationWorker::new(
            pool.clone(),
            registry,
            WorkerConfig::default(),
            CancellationToken::new(),
        );
        (worker, storage, tmp, repo_id, repo_key)
    }

    async fn transfer_one(
        worker: &MigrationWorker,
        storage: &Arc<dyn StorageBackend>,
        files: &std::collections::HashMap<String, bytes::Bytes>,
        repo_key: &str,
        package_type: &str,
        path: &str,
    ) -> Result<TransferResult, MigrationError> {
        let keys = RepoKeys {
            source: repo_key.to_string(),
            target: repo_key.to_string(),
        };
        worker
            .transfer_artifact(
                None,
                Arc::new(MapSource {
                    files: files.clone(),
                }),
                storage.clone(),
                &keys,
                package_type,
                path,
                false,
                &ExpectedChecksums {
                    sha256: None,
                    sha1: None,
                },
                None,
            )
            .await
    }

    /// #7403: an imported artifact brings no scan, so a target that scans
    /// uploads scans it. With the durable queue on it waits in the backfill
    /// band, behind new uploads. In process it is scanned at once. `_queued`
    /// keeps the queue rows away from other tests' workers
    #[tokio::test]
    async fn an_imported_artifact_is_scanned_in_a_target_that_scans_uploads_7403_queued() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut failures = Vec::new();
        for queued in [true, false] {
            let (worker, storage, tmp, repo_id, repo_key) =
                setup_repo_for_import(&pool, "mig7403", "generic").await;
            sqlx::query(
                "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, \
                     scan_on_proxy, block_on_policy_violation, severity_threshold) \
                 VALUES ($1, true, true, false, true, 'high')",
            )
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("scan config");
            let base = tmp.path().to_string_lossy().into_owned();
            let registry = Arc::new(
                StorageRegistry::new(std::collections::HashMap::new(), "filesystem".to_string())
                    .with_filesystem_bucket_root(&base),
            );
            let scanner =
                crate::services::scanner_service::ScannerService::new_for_test_with_scanners(
                    pool.clone(),
                    vec![tdh::upload_probe_scanner()],
                    storage.clone(),
                    registry,
                    base.clone(),
                    tmp.path()
                        .join("scan-workspace")
                        .to_string_lossy()
                        .into_owned(),
                );
            scanner.set_scan_queue_enabled(queued);
            let worker = worker.with_scanner(Some(Arc::new(scanner)));
            let path = "pkg/7403/tool-1.0.bin";
            let mut files = std::collections::HashMap::new();
            files.insert(
                path.to_string(),
                bytes::Bytes::from_static(b"mig7403-imported"),
            );
            transfer_one(&worker, &storage, &files, &repo_key, "generic", path)
                .await
                .expect("import");
            let artifact: Uuid = sqlx::query_scalar(
                "SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
            )
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("imported row");
            if queued {
                let jobs: Vec<(String, i16)> =
                    sqlx::query_as("SELECT kind, priority FROM scan_queue WHERE artifact_id = $1")
                        .bind(artifact)
                        .fetch_all(&pool)
                        .await
                        .expect("queue rows");
                let want = vec![(
                    "hosted_upload".to_string(),
                    crate::services::scan_queue::PRIORITY_BACKFILL,
                )];
                if jobs != want {
                    failures.push(format!("queued: jobs {jobs:?}, want {want:?}"));
                }
            } else {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
                let scanned = loop {
                    let done: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM scan_results WHERE artifact_id = $1 \
                             AND scan_type = 'malware' AND status = 'completed')",
                    )
                    .bind(artifact)
                    .fetch_one(&pool)
                    .await
                    .expect("scan rows");
                    if done || std::time::Instant::now() >= deadline {
                        break done;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                };
                if !scanned {
                    failures.push("in process: the import was never scanned".to_string());
                }
            }
            for sql in [
                "DELETE FROM scan_queue WHERE artifact_id IN \
                     (SELECT id FROM artifacts WHERE repository_id = $1)",
                "DELETE FROM scan_results WHERE repository_id = $1",
                "DELETE FROM scan_configs WHERE repository_id = $1",
                "DELETE FROM artifacts WHERE repository_id = $1",
                "DELETE FROM repositories WHERE id = $1",
            ] {
                let _ = sqlx::query(sql).bind(repo_id).execute(&pool).await;
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A renamed repo (`repo_mappings`) reads from the source key but must
    /// land under the *target* repo. `process_single_artifact` is the method
    /// that threads the source/target split through the duplicate check,
    /// transfer, and DB write, so drive it with `source != target` and assert
    /// the bytes get stored under the target repo. DB-gated via `try_pool`.
    #[tokio::test]
    async fn test_process_single_artifact_reads_source_writes_target() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The destination repo exists under the TARGET key only.
        let (worker, storage, _tmp, repo_id, target_key) =
            setup_repo_for_import(&pool, "mig-rename", "generic").await;

        let body = bytes::Bytes::from_static(b"rename-body-3021");
        let artifact_path = "pkg/1.0/file.txt";
        let mut files = std::collections::HashMap::new();
        files.insert(artifact_path.to_string(), body.clone());

        // source != target: MapSource keys by path (ignores repo key), so the
        // source key is arbitrary; the DB write must resolve by target_key.
        let keys = RepoKeys {
            source: "network-team-python".to_string(),
            target: target_key.clone(),
        };

        let (mut completed, mut failed, mut skipped, mut transferred) = (0i32, 0i32, 0i32, 0i64);
        worker
            .process_single_artifact(
                Uuid::new_v4(), // no migration_items row; the status UPDATE no-ops
                Arc::new(MapSource {
                    files: files.clone(),
                }),
                storage.clone(),
                &keys,
                "generic",
                artifact_path,
                artifact_path,
                body.len() as i64,
                ExpectedChecksums {
                    sha256: None,
                    sha1: None,
                },
                ConflictResolution::Overwrite,
                false,
                &mut completed,
                &mut failed,
                &mut skipped,
                &mut transferred,
                None,
            )
            .await
            .expect("process_single_artifact");

        assert_eq!((completed, failed, skipped), (1, 0, 0));
        assert_eq!(transferred, body.len() as i64);
        // The artifact row landed under the TARGET repo, not the source key.
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("count artifacts under target repo");
        assert_eq!(count, 1);
    }

    /// A Nexus repository of plain files has no components, only assets. The
    /// real Nexus client lists them through `/assets`, and the worker stores
    /// each at its Nexus path in a generic repository, verified against the
    /// sha256/sha1 Nexus advertises. A file whose advertised digest does not
    /// match the bytes fails, so the digests really are checked.
    #[tokio::test]
    async fn test_nexus_component_less_assets_migrate_with_checksums() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::nexus_client::{NexusAuth, NexusClient, NexusClientConfig};
        use wiremock::matchers::{method, path, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, target_key) =
            setup_repo_for_import(&pool, "mig-nexus-assets", "generic").await;
        let (_unused_key, conn_id, job_id) = seed_single_repo_job(&pool, "mig-nexus-assets").await;

        // (Nexus path, body, sha1 of the body as Nexus reports it)
        let files: [(&str, &[u8], &str); 3] = [
            (
                "/fixtures/ios/fixture.json",
                b"{\"mail\":\"ios\"}",
                "27c590b03e18d9bbcab5f5684fd82aa249543f39",
            ),
            (
                "docs/web/top.ics",
                b"BEGIN:VCALENDAR",
                "a6df46ec8e5798b513895443c777dba0a415e0fd",
            ),
            (
                "fixtures/users/corrupt.bin",
                b"bytes nexus did not hash",
                "2123e63b02c25aa279da791dee2614480bb34dbb",
            ),
        ];
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/service/rest/v1/components"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "items": [], "continuationToken": null })),
            )
            .mount(&server)
            .await;
        let asset = |(p, body, sha1): (&str, &[u8], &str), sha256: String| {
            serde_json::json!({
                "id": p,
                "format": "raw",
                "path": p,
                "checksum": {
                    "sha1": sha1,
                    "sha256": sha256,
                    "md5": "00000000000000000000000000000000"
                },
                "fileSize": body.len()
            })
        };
        let pages = [
            (
                None,
                Some("a1"),
                vec![asset(files[0], sha256_hex_of(files[0].1))],
            ),
            (
                Some("a1"),
                None,
                vec![
                    asset(files[1], sha256_hex_of(files[1].1)),
                    asset(files[2], sha256_hex_of(b"other bytes")),
                ],
            ),
        ];
        for (token, next, items) in pages {
            let route = Mock::given(method("GET"))
                .and(path("/service/rest/v1/assets"))
                .and(query_param("repository", "test-data"));
            let route = match token {
                Some(t) => route.and(query_param("continuationToken", t)),
                None => route.and(query_param_is_missing("continuationToken")),
            };
            route
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "items": items, "continuationToken": next }),
                ))
                .mount(&server)
                .await;
        }
        for (p, body, _) in files {
            Mock::given(method("GET"))
                .and(path(format!(
                    "/repository/test-data/{}",
                    p.trim_start_matches('/')
                )))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
                .mount(&server)
                .await;
        }

        let client = NexusClient::new(NexusClientConfig {
            base_url: server.uri(),
            auth: NexusAuth {
                username: "u".into(),
                password: "p".into(),
            },
            throttle_delay_ms: 0,
            ..Default::default()
        })
        .expect("build nexus client");

        let keys = RepoKeys {
            source: "test-data".to_string(),
            target: target_key.clone(),
        };
        let (mut completed, mut failed, mut skipped, mut transferred) = (0i32, 0i32, 0i32, 0i64);
        let (mut discovered, mut discovered_bytes) = (0i32, 0i64);
        let outcome = worker
            .process_repository_artifacts(
                job_id,
                Arc::new(client),
                storage.clone(),
                &keys,
                "generic",
                None,
                None,
                &[],
                ConflictResolution::Skip,
                false,
                &mut completed,
                &mut failed,
                &mut skipped,
                &mut transferred,
                &mut discovered,
                &mut discovered_bytes,
                None,
            )
            .await
            .expect("process the Nexus repository");

        assert!(matches!(outcome, RepoProcessOutcome::Completed));
        assert_eq!(discovered, 3, "all three component-less assets are listed");
        assert_eq!(
            (completed, failed, skipped),
            (2, 1, 0),
            "two files migrate, the one with a wrong advertised sha256 fails"
        );

        let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT path, checksum_sha256, checksum_sha1 FROM artifacts \
             WHERE repository_id = $1 AND is_deleted = false ORDER BY path",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .expect("read migrated artifacts");
        assert_eq!(
            rows,
            vec![
                (
                    "docs/web/top.ics".to_string(),
                    sha256_hex_of(files[1].1),
                    Some(files[1].2.to_string()),
                ),
                (
                    "fixtures/ios/fixture.json".to_string(),
                    sha256_hex_of(files[0].1),
                    Some(files[0].2.to_string()),
                ),
            ],
            "each file lands at its Nexus path with its digests"
        );

        sqlx::query("DELETE FROM migration_jobs WHERE id = $1")
            .bind(job_id)
            .execute(&pool)
            .await
            .ok();
        sqlx::query("DELETE FROM source_connections WHERE id = $1")
            .bind(conn_id)
            .execute(&pool)
            .await
            .ok();
    }

    /// A Nexus whose `test-data` raw repository holds `old_pages` pages of
    /// components modified in 2020, then one page with a single component
    /// modified in 2026, so a `date_from` of 2025 leaves the first
    /// `old_pages` pages empty (#6260). Returns the server and a client whose
    /// listing calls fetch at most `budget` upstream pages each.
    async fn windowed_nexus(
        old_pages: usize,
        budget: usize,
    ) -> (
        wiremock::MockServer,
        crate::services::nexus_client::NexusClient,
    ) {
        use crate::services::nexus_client::{NexusAuth, NexusClient, NexusClientConfig};
        use wiremock::matchers::{method, path, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let body: &[u8] = b"new bytes";
        let component = |n: usize, modified: &str, sha256: String| {
            serde_json::json!({
                "id": format!("c{n}"),
                "repository": "test-data",
                "format": "raw",
                "name": format!("f{n}"),
                "assets": [{
                    "id": format!("a{n}"),
                    "format": "raw",
                    "path": format!("w/f{n}.bin"),
                    "checksum": { "sha256": sha256 },
                    "fileSize": body.len(),
                    "lastModified": modified
                }]
            })
        };
        let server = MockServer::start().await;
        for page in 0..=old_pages {
            let items = if page < old_pages {
                vec![component(
                    page,
                    "2020-01-01T00:00:00.000+00:00",
                    "0".repeat(64),
                )]
            } else {
                vec![component(
                    page,
                    "2026-01-01T00:00:00.000+00:00",
                    sha256_hex_of(body),
                )]
            };
            let next = (page < old_pages).then(|| format!("t{}", page + 1));
            let route = Mock::given(method("GET"))
                .and(path("/service/rest/v1/components"))
                .and(query_param("repository", "test-data"));
            let route = if page == 0 {
                route.and(query_param_is_missing("continuationToken"))
            } else {
                route.and(query_param("continuationToken", format!("t{page}")))
            };
            route
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "items": items, "continuationToken": next }),
                ))
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/service/rest/v1/assets"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "items": [], "continuationToken": null })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/repository/test-data/w/f{old_pages}.bin")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
            .mount(&server)
            .await;
        let client = NexusClient::new(NexusClientConfig {
            base_url: server.uri(),
            auth: NexusAuth {
                username: "u".into(),
                password: "p".into(),
            },
            throttle_delay_ms: 0,
            list_page_budget: budget,
            ..Default::default()
        })
        .expect("build nexus client");
        (server, client)
    }

    async fn component_requests(server: &wiremock::MockServer) -> usize {
        server
            .received_requests()
            .await
            .expect("wiremock records requests")
            .iter()
            .filter(|r| r.url.path() == "/service/rest/v1/components")
            .count()
    }

    /// A Nexus listing call that stops on its page budget hands back an empty
    /// page that is not the end of the repository (#6260). The worker must
    /// list again rather than read it as the end, or a narrow window over a
    /// large repository would migrate nothing.
    #[tokio::test]
    async fn test_nexus_budgeted_empty_pages_do_not_end_the_walk_6260() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, _repo_id, target_key) =
            setup_repo_for_import(&pool, "mig-nexus-budget", "generic").await;
        let (_unused_key, conn_id, job_id) = seed_single_repo_job(&pool, "mig-nexus-budget").await;
        let (server, client) = windowed_nexus(6, 2).await;

        let keys = RepoKeys {
            source: "test-data".to_string(),
            target: target_key.clone(),
        };
        let (mut completed, mut failed, mut skipped, mut transferred) = (0i32, 0i32, 0i32, 0i64);
        let (mut discovered, mut discovered_bytes) = (0i32, 0i64);
        let outcome = worker
            .process_repository_artifacts(
                job_id,
                Arc::new(client),
                storage.clone(),
                &keys,
                "generic",
                Some("2025-01-01T00:00:00+00:00"),
                None,
                &[],
                ConflictResolution::Skip,
                false,
                &mut completed,
                &mut failed,
                &mut skipped,
                &mut transferred,
                &mut discovered,
                &mut discovered_bytes,
                None,
            )
            .await
            .expect("process the windowed Nexus repository");

        assert!(matches!(outcome, RepoProcessOutcome::Completed));
        assert_eq!(
            (discovered, completed, failed),
            (1, 1, 0),
            "the one in-window component behind six out-of-window pages migrates"
        );
        assert_eq!(
            component_requests(&server).await,
            7,
            "each upstream page is still fetched exactly once"
        );

        sqlx::query("DELETE FROM migration_jobs WHERE id = $1")
            .bind(job_id)
            .execute(&pool)
            .await
            .ok();
        sqlx::query("DELETE FROM source_connections WHERE id = $1")
            .bind(conn_id)
            .execute(&pool)
            .await
            .ok();
    }

    /// While a Nexus listing walks pages that hold nothing in the window, a
    /// cancel must stop the job within one page budget, not after the whole
    /// repository (#6260). The per-artifact check never runs for an empty
    /// page, so the worker checks between budgeted calls.
    #[tokio::test]
    async fn test_nexus_cancel_is_seen_between_budgeted_listing_calls_6260() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, _repo_id, target_key) =
            setup_repo_for_import(&pool, "mig-nexus-cancel", "generic").await;
        let (_unused_key, conn_id, job_id) = seed_single_repo_job(&pool, "mig-nexus-cancel").await;
        sqlx::query("UPDATE migration_jobs SET status = 'cancelled' WHERE id = $1")
            .bind(job_id)
            .execute(&pool)
            .await
            .expect("cancel the job");
        let (server, client) = windowed_nexus(40, 3).await;

        let keys = RepoKeys {
            source: "test-data".to_string(),
            target: target_key.clone(),
        };
        let (mut completed, mut failed, mut skipped, mut transferred) = (0i32, 0i32, 0i32, 0i64);
        let (mut discovered, mut discovered_bytes) = (0i32, 0i64);
        let outcome = worker
            .process_repository_artifacts(
                job_id,
                Arc::new(client),
                storage.clone(),
                &keys,
                "generic",
                Some("2025-01-01T00:00:00+00:00"),
                None,
                &[],
                ConflictResolution::Skip,
                false,
                &mut completed,
                &mut failed,
                &mut skipped,
                &mut transferred,
                &mut discovered,
                &mut discovered_bytes,
                None,
            )
            .await
            .expect("process the windowed Nexus repository");

        assert!(matches!(outcome, RepoProcessOutcome::Interrupted));
        assert_eq!(
            component_requests(&server).await,
            3,
            "the cancel is seen after one budget of pages, not after all 41"
        );
        assert_eq!(completed, 0);

        sqlx::query("DELETE FROM migration_jobs WHERE id = $1")
            .bind(job_id)
            .execute(&pool)
            .await
            .ok();
        sqlx::query("DELETE FROM source_connections WHERE id = $1")
            .bind(conn_id)
            .execute(&pool)
            .await
            .ok();
    }

    /// Past the Nexus dedupe cap the asset walk lists a component's file a
    /// second time (#6360). The worker must drop that row without counting it:
    /// the job's totals and its skipped count describe three artifacts, not
    /// four.
    #[tokio::test]
    async fn test_nexus_duplicate_past_the_dedupe_cap_is_not_counted_6360() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::nexus_client::{NexusAuth, NexusClient, NexusClientConfig};
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, _repo_id, target_key) =
            setup_repo_for_import(&pool, "mig-nexus-dupcap", "generic").await;
        let (_unused_key, conn_id, job_id) = seed_single_repo_job(&pool, "mig-nexus-dupcap").await;

        let files: [(&str, &[u8]); 3] = [
            ("com/ex/lib/1.0/lib-1.0.jar", b"jar bytes"),
            ("com/ex/lib/1.0/lib-1.0.pom", b"<project/>"),
            ("docs/install.txt", b"read me"),
        ];
        let asset = |(p, body): (&str, &[u8])| {
            serde_json::json!({
                "id": p,
                "format": "maven2",
                "path": p,
                "checksum": { "sha256": sha256_hex_of(body) },
                "fileSize": body.len()
            })
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/service/rest/v1/components"))
            .and(query_param("repository", "test-data"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": [{
                    "id": "c1", "repository": "test-data", "format": "maven2",
                    "group": "com.ex", "name": "lib", "version": "1.0",
                    "assets": [asset(files[0]), asset(files[1])]
                }],
                "continuationToken": null
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/service/rest/v1/assets"))
            .and(query_param("repository", "test-data"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": [asset(files[0]), asset(files[1]), asset(files[2])],
                "continuationToken": null
            })))
            .mount(&server)
            .await;
        for (p, body) in files {
            Mock::given(method("GET"))
                .and(path(format!("/repository/test-data/{p}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
                .mount(&server)
                .await;
        }
        let client = NexusClient::new(NexusClientConfig {
            base_url: server.uri(),
            auth: NexusAuth {
                username: "u".into(),
                password: "p".into(),
            },
            throttle_delay_ms: 0,
            // The jar is recorded; the pom is not and is listed again.
            listed_paths_cap: 1,
            ..Default::default()
        })
        .expect("build nexus client");

        let keys = RepoKeys {
            source: "test-data".to_string(),
            target: target_key.clone(),
        };
        let (mut completed, mut failed, mut skipped, mut transferred) = (0i32, 0i32, 0i32, 0i64);
        let (mut discovered, mut discovered_bytes) = (0i32, 0i64);
        let outcome = worker
            .process_repository_artifacts(
                job_id,
                Arc::new(client),
                storage.clone(),
                &keys,
                "generic",
                None,
                None,
                &[],
                ConflictResolution::Overwrite,
                false,
                &mut completed,
                &mut failed,
                &mut skipped,
                &mut transferred,
                &mut discovered,
                &mut discovered_bytes,
                None,
            )
            .await
            .expect("process the Nexus repository");

        assert!(matches!(outcome, RepoProcessOutcome::Completed));
        let bytes: i64 = files.iter().map(|(_, b)| b.len() as i64).sum();
        assert_eq!(
            (discovered, discovered_bytes, completed, failed, skipped),
            (3, bytes, 3, 0, 0),
            "three artifacts, each counted once, even with overwrite"
        );
        assert_eq!(
            server
                .received_requests()
                .await
                .expect("wiremock records requests")
                .iter()
                .filter(|r| r.url.path().starts_with("/repository/"))
                .count(),
            3,
            "the duplicate row is not downloaded again"
        );

        sqlx::query("DELETE FROM migration_jobs WHERE id = $1")
            .bind(job_id)
            .execute(&pool)
            .await
            .ok();
        sqlx::query("DELETE FROM source_connections WHERE id = $1")
            .bind(conn_id)
            .execute(&pool)
            .await
            .ok();
    }

    /// #7622: Artifactory applies the limit, then drops the rows the account
    /// cannot read, so a page can be short while more rows follow. The walk
    /// has to go on, and the rows the next offset lists again are not counted
    /// twice. The source here is an open source edition, which refuses
    /// `.sort()`.
    #[tokio::test]
    async fn test_artifactory_short_page_does_not_end_the_walk_7622() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, target_key) =
            setup_repo_for_import(&pool, "mig-aql-short", "generic").await;
        let (_unused_key, conn_id, job_id) = seed_single_repo_job(&pool, "mig-aql-short").await;

        // The server cuts a page at three rows and then drops `hidden.bin`.
        const FILES: [&str; 5] = ["a.bin", "hidden.bin", "c.bin", "d.bin", "e.bin"];
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/search/aql"))
            .respond_with(|request: &Request| {
                let query = String::from_utf8_lossy(&request.body).into_owned();
                if query.contains(".sort(") {
                    return ResponseTemplate::new(400).set_body_string(
                        "Sorting is not supported by AQL in the open source version",
                    );
                }
                let offset: usize = query
                    .split(".offset(")
                    .nth(1)
                    .and_then(|rest| rest.split(')').next())
                    .and_then(|n| n.parse().ok())
                    .expect("the query has an offset");
                let rows: Vec<_> = FILES
                    .iter()
                    .skip(offset)
                    .take(3)
                    .filter(|name| **name != "hidden.bin")
                    .map(|name| {
                        serde_json::json!({
                            "repo": "test-data", "path": "dir", "name": name, "size": 5
                        })
                    })
                    .collect();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "range": {
                        "start_pos": offset, "end_pos": offset + rows.len(), "total": rows.len()
                    },
                    "results": rows
                }))
            })
            .mount(&server)
            .await;
        for name in FILES.iter().filter(|name| **name != "hidden.bin") {
            Mock::given(method("GET"))
                .and(path(format!("/test-data/dir/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_string(*name))
                .expect(1)
                .mount(&server)
                .await;
        }

        let keys = RepoKeys {
            source: "test-data".to_string(),
            target: target_key.clone(),
        };
        let (mut completed, mut failed, mut skipped, mut transferred) = (0i32, 0i32, 0i32, 0i64);
        let (mut discovered, mut discovered_bytes) = (0i32, 0i64);
        let outcome = worker
            .process_repository_artifacts(
                job_id,
                Arc::new(
                    crate::services::artifactory_client::ArtifactoryClient::for_tests(server.uri()),
                ),
                storage.clone(),
                &keys,
                "generic",
                None,
                None,
                &[],
                ConflictResolution::Overwrite,
                false,
                &mut completed,
                &mut failed,
                &mut skipped,
                &mut transferred,
                &mut discovered,
                &mut discovered_bytes,
                None,
            )
            .await;
        cleanup_repo(&pool, repo_id).await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;

        assert!(matches!(outcome, Ok(RepoProcessOutcome::Completed)));
        assert_eq!(
            (discovered, discovered_bytes, completed, failed, skipped),
            (4, 20, 4, 0, 0),
            "every readable file is migrated, and counted once"
        );
    }

    /// End-to-end #2457 import over the Artifactory source layout: a config
    /// blob, a layer blob, and a tagged image manifest must land in the OCI
    /// index (oci_blobs + oci_tags + manifest_blob_refs) with bytes at the
    /// digest-addressed keys the V2 pull path reads. Pre-fix, none of these
    /// rows existed and the tag pulled as MANIFEST_UNKNOWN.
    #[tokio::test]
    async fn test_docker_import_registers_manifest_and_blobs_artifactory_layout() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2457-art", "docker").await;

        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\"}");
        let layer_bytes = bytes::Bytes::from_static(b"layer-bytes-2457");
        let config_hex = sha256_hex_of(&config_bytes);
        let layer_hex = sha256_hex_of(&layer_bytes);
        let manifest = docker_image_manifest_json(&config_bytes, &layer_bytes);
        let manifest_bytes = bytes::Bytes::from(manifest);
        let manifest_digest = format!("sha256:{}", sha256_hex_of(&manifest_bytes));

        let config_path = format!("hello/latest/sha256__{config_hex}");
        let layer_path = format!("hello/latest/sha256__{layer_hex}");
        let manifest_path = "hello/latest/manifest.json".to_string();
        let mut files = std::collections::HashMap::new();
        files.insert(config_path.clone(), config_bytes.clone());
        files.insert(layer_path.clone(), layer_bytes.clone());
        files.insert(manifest_path.clone(), manifest_bytes.clone());

        for path in [&config_path, &layer_path, &manifest_path] {
            transfer_one(&worker, &storage, &files, &repo_key, "docker", path)
                .await
                .unwrap_or_else(|e| panic!("transfer of {path} failed: {e}"));
        }

        // Tag row resolves the migrated tag to the manifest digest.
        let tag_row: Option<(String, String)> = sqlx::query_as(
            "SELECT manifest_digest, manifest_content_type FROM oci_tags \
             WHERE repository_id = $1 AND name = 'hello' AND tag = 'latest'",
        )
        .bind(repo_id)
        .fetch_optional(&pool)
        .await
        .expect("query oci_tags");
        let (digest, content_type) = tag_row.expect("migrated tag must be registered in oci_tags");
        assert_eq!(digest, manifest_digest);
        // Stored media type must match the body's own mediaType — a Docker
        // schema2 body stored under the OCI type breaks `docker pull`.
        assert_eq!(
            content_type,
            "application/vnd.docker.distribution.manifest.v2+json"
        );

        // Manifest bytes live at the digest-addressed key the V2 GET reads.
        let stored = storage
            .get(&format!("oci-manifests/{manifest_digest}"))
            .await
            .expect("manifest bytes at oci-manifests/<digest>");
        assert_eq!(stored, manifest_bytes);

        // Both blobs registered and their bytes at oci-blobs/<digest>.
        for hex in [&config_hex, &layer_hex] {
            let blob: Option<(String,)> = sqlx::query_as(
                "SELECT storage_key FROM oci_blobs WHERE repository_id = $1 AND digest = $2",
            )
            .bind(repo_id)
            .bind(format!("sha256:{hex}"))
            .fetch_optional(&pool)
            .await
            .expect("query oci_blobs");
            let (key,) = blob.expect("blob must be registered in oci_blobs");
            assert!(storage.exists(&key).await.unwrap(), "blob bytes at {key}");
        }

        // Image manifest edges recorded for GC protection.
        let ref_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM manifest_blob_refs WHERE repository_id = $1 AND manifest_digest = $2",
        )
        .bind(repo_id)
        .bind(&manifest_digest)
        .fetch_one(&pool)
        .await
        .expect("count manifest_blob_refs");
        assert_eq!(ref_count.0, 2, "config + layer edges must be recorded");

        // Only the manifest produces an `artifacts` row for the UI/download
        // API — the config and layer blobs live only in `oci_blobs`, matching
        // the live push path.
        let artifact_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("count artifacts");
        assert_eq!(artifact_count.0, 1);

        // The manifest row carries the canonical `v2/<image>/manifests/<tag>`
        // identity + `<image>:<tag>` name + sniffed media type, not the legacy
        // repo-prefixed path and octet-stream content type. Its size is the
        // referenced config + layer sizes (14 + 16 = 30), not the manifest
        // body byte count.
        let manifest_row: (String, String, Option<String>, String, i64) = sqlx::query_as(
            "SELECT path, name, version, content_type, size_bytes FROM artifacts \
             WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("query manifest artifact");
        assert_eq!(manifest_row.0, "v2/hello/manifests/latest");
        assert_eq!(manifest_row.1, "hello:latest");
        assert_eq!(manifest_row.2, Some("latest".to_string()));
        assert_eq!(
            manifest_row.3,
            "application/vnd.docker.distribution.manifest.v2+json"
        );
        assert_eq!(manifest_row.4, 30, "config + layer sizes, not body size");

        // Re-import is idempotent (ON CONFLICT paths, no errors).
        transfer_one(
            &worker,
            &storage,
            &files,
            &repo_key,
            "docker",
            &manifest_path,
        )
        .await
        .expect("re-import of the manifest must be idempotent");

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// #5264: an Artifactory `helmoci` chart (Helm config blob, chart layer,
    /// OCI image manifest with Helm media types) must land in the OCI index
    /// the way a native `helm push` does, so `helm pull oci://` resolves the
    /// imported tag. The test starts from the source-reported `helmoci` type
    /// and runs it through `prepare_repository_migration`, the same way the
    /// worker does, so it exercises the `helmoci` -> `helm_oci` mapping rather
    /// than an already-normalized type.
    #[tokio::test]
    async fn test_helm_oci_import_registers_manifest_and_blobs_artifactory_layout() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::artifactory_client::RepositoryListItem;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let source_repo = RepositoryListItem {
            key: "charts-oci".to_string(),
            repo_type: "local".to_string(),
            package_type: "helmoci".to_string(),
            ..Default::default()
        };
        let config = MigrationService::prepare_repository_migration(&source_repo, None)
            .expect("prepare helmoci repository");
        let package_type = config.package_type.as_str();
        let (worker, storage, _tmp, repo_id, repo_key) = setup_repo_for_import(
            &pool,
            "mig5264-helmoci",
            &MigrationService::target_repository_format(package_type),
        )
        .await;

        let config_bytes =
            bytes::Bytes::from_static(b"{\"name\":\"mychart\",\"version\":\"0.1.0\"}");
        let chart_bytes = bytes::Bytes::from_static(b"chart-tgz-bytes-5264");
        let config_hex = sha256_hex_of(&config_bytes);
        let chart_hex = sha256_hex_of(&chart_bytes);
        let manifest = format!(
            "{{\"schemaVersion\":2,\
              \"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
              \"config\":{{\"mediaType\":\"application/vnd.cncf.helm.config.v1+json\",\"size\":{},\"digest\":\"sha256:{}\"}},\
              \"layers\":[{{\"mediaType\":\"application/vnd.cncf.helm.chart.content.v1.tar+gzip\",\"size\":{},\"digest\":\"sha256:{}\"}}]}}",
            config_bytes.len(),
            config_hex,
            chart_bytes.len(),
            chart_hex
        );
        let manifest_bytes = bytes::Bytes::from(manifest);
        let manifest_digest = format!("sha256:{}", sha256_hex_of(&manifest_bytes));

        let config_path = format!("mychart/0.1.0/sha256__{config_hex}");
        let chart_path = format!("mychart/0.1.0/sha256__{chart_hex}");
        let manifest_path = "mychart/0.1.0/manifest.json".to_string();
        let mut files = std::collections::HashMap::new();
        files.insert(config_path.clone(), config_bytes.clone());
        files.insert(chart_path.clone(), chart_bytes.clone());
        files.insert(manifest_path.clone(), manifest_bytes.clone());

        for path in [&config_path, &chart_path, &manifest_path] {
            transfer_one(&worker, &storage, &files, &repo_key, package_type, path)
                .await
                .unwrap_or_else(|e| panic!("transfer of {path} failed: {e}"));
        }

        let digest: Option<String> = sqlx::query_scalar(
            "SELECT manifest_digest FROM oci_tags \
             WHERE repository_id = $1 AND name = 'mychart' AND tag = '0.1.0'",
        )
        .bind(repo_id)
        .fetch_optional(&pool)
        .await
        .expect("query oci_tags");
        assert_eq!(
            digest.as_deref(),
            Some(manifest_digest.as_str()),
            "mychart:0.1.0 must resolve to the manifest digest"
        );

        for hex in [&config_hex, &chart_hex] {
            let blob: Option<(String,)> = sqlx::query_as(
                "SELECT storage_key FROM oci_blobs WHERE repository_id = $1 AND digest = $2",
            )
            .bind(repo_id)
            .bind(format!("sha256:{hex}"))
            .fetch_optional(&pool)
            .await
            .expect("query oci_blobs");
            let (key,) = blob.expect("blob must be registered in oci_blobs");
            assert!(storage.exists(&key).await.unwrap(), "blob bytes at {key}");
        }

        let ref_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM manifest_blob_refs WHERE repository_id = $1 AND manifest_digest = $2",
        )
        .bind(repo_id)
        .bind(&manifest_digest)
        .fetch_one(&pool)
        .await
        .expect("count manifest_blob_refs");
        assert_eq!(
            ref_count.0, 2,
            "config + chart layer edges must be recorded"
        );

        let artifact_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("count artifacts");
        assert_eq!(
            artifact_count.0, 1,
            "only the manifest gets an artifacts row"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// Multi-arch over the Nexus source layout: the child image manifest
    /// (digest reference) and the index (tag reference) are separate source
    /// artifacts; importing both must record the parent->child edge in
    /// oci_manifest_refs and register the child under its digest.
    #[tokio::test]
    async fn test_docker_import_multiarch_index_nexus_layout() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2457-nx", "docker").await;

        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\"}");
        let config_hex = sha256_hex_of(&config_bytes);
        let child = format!(
            "{{\"schemaVersion\":2,\
              \"config\":{{\"size\":{},\"digest\":\"sha256:{}\"}},\
              \"layers\":[]}}",
            config_bytes.len(),
            config_hex
        );
        let child_bytes = bytes::Bytes::from(child);
        let child_hex = sha256_hex_of(&child_bytes);
        let index = format!(
            "{{\"schemaVersion\":2,\
              \"mediaType\":\"application/vnd.oci.image.index.v1+json\",\
              \"manifests\":[{{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
              \"size\":{},\"digest\":\"sha256:{}\",\
              \"platform\":{{\"architecture\":\"amd64\",\"os\":\"linux\"}}}}]}}",
            child_bytes.len(),
            child_hex
        );
        let index_bytes = bytes::Bytes::from(index);
        let index_digest = format!("sha256:{}", sha256_hex_of(&index_bytes));

        let blob_path = format!("v2/app/blobs/sha256:{config_hex}");
        let child_path = format!("v2/app/manifests/sha256:{child_hex}");
        let index_path = "v2/app/manifests/latest".to_string();
        let mut files = std::collections::HashMap::new();
        files.insert(blob_path.clone(), config_bytes.clone());
        files.insert(child_path.clone(), child_bytes.clone());
        files.insert(index_path.clone(), index_bytes.clone());

        for path in [&blob_path, &child_path, &index_path] {
            transfer_one(&worker, &storage, &files, &repo_key, "docker", path)
                .await
                .unwrap_or_else(|e| panic!("transfer of {path} failed: {e}"));
        }

        // Tag resolves to the index, stored with an index media type so the
        // GC gate treats it as an index.
        let tag_row: Option<(String, String)> = sqlx::query_as(
            "SELECT manifest_digest, manifest_content_type FROM oci_tags \
             WHERE repository_id = $1 AND name = 'app' AND tag = 'latest'",
        )
        .bind(repo_id)
        .fetch_optional(&pool)
        .await
        .expect("query oci_tags");
        let (digest, content_type) = tag_row.expect("index tag must be registered");
        assert_eq!(digest, index_digest);
        assert_eq!(content_type, "application/vnd.oci.image.index.v1+json");

        // Parent->child edge recorded; child registered under its digest.
        let edge: Option<(String,)> = sqlx::query_as(
            "SELECT child_digest FROM oci_manifest_refs \
             WHERE repository_id = $1 AND parent_digest = $2",
        )
        .bind(repo_id)
        .bind(&index_digest)
        .fetch_optional(&pool)
        .await
        .expect("query oci_manifest_refs");
        assert_eq!(edge.expect("index edge").0, format!("sha256:{child_hex}"));

        let child_row: Option<(String,)> = sqlx::query_as(
            "SELECT manifest_digest FROM oci_tags \
             WHERE repository_id = $1 AND manifest_digest = $2 LIMIT 1",
        )
        .bind(repo_id)
        .bind(format!("sha256:{child_hex}"))
        .fetch_optional(&pool)
        .await
        .expect("query child tag row");
        assert!(
            child_row.is_some(),
            "child manifest must resolve by digest (as the live push path records it)"
        );
        assert!(
            storage
                .exists(&format!("oci-manifests/sha256:{child_hex}"))
                .await
                .unwrap(),
            "child manifest bytes at its digest-addressed key"
        );

        // #3533: both manifests are enumerated in `artifacts` exactly as a
        // native push records them — the tagged index under its tag, the
        // child under its digest — and the child, which the referenced-content
        // walk ALSO registers, lands exactly once (same shared upsert, same
        // path). No legacy-shaped rows, no per-blob rows.
        let rows: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
            "SELECT path, name, version, content_type FROM artifacts \
             WHERE repository_id = $1 AND is_deleted = false ORDER BY path",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .expect("query artifacts");
        assert_eq!(rows.len(), 2, "index + child only: {rows:?}");
        assert_eq!(rows[0].0, "v2/app/manifests/latest");
        assert_eq!(rows[0].1, "app:latest");
        assert_eq!(rows[0].2.as_deref(), Some("latest"));
        assert_eq!(rows[0].3, "application/vnd.oci.image.index.v1+json");
        assert_eq!(rows[1].0, format!("v2/app/manifests/sha256:{child_hex}"));
        assert_eq!(rows[1].1, format!("app:sha256:{child_hex}"));
        assert_eq!(
            rows[1].2.as_deref(),
            Some(format!("sha256:{child_hex}").as_str())
        );
        assert_eq!(rows[1].3, "application/vnd.oci.image.manifest.v1+json");

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// #2457 ROOT: a real Nexus enumerates ONLY the tag manifests. Importing
    /// just the index tag (its child manifests + all config/layer blobs are
    /// available by digest but NOT enumerated) must leave the image fully
    /// pullable: the walker fetches the child manifest and every blob, so
    /// `oci_blobs` is populated and the child resolves by digest. This is the
    /// exact shape the oracle exercises — the child/blobs are NOT pre-seeded as
    /// their own transfer items (that masking pre-seed hid the bug).
    #[tokio::test]
    async fn test_docker_import_walks_referenced_content_nexus_only_tags() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2457-walk", "docker").await;

        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\",\"arch\":\"amd64\"}");
        let layer_bytes = bytes::Bytes::from_static(b"real-layer-bytes-2457-walk");
        let config_hex = sha256_hex_of(&config_bytes);
        let layer_hex = sha256_hex_of(&layer_bytes);
        let child = format!(
            "{{\"schemaVersion\":2,\
              \"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
              \"config\":{{\"size\":{},\"digest\":\"sha256:{}\"}},\
              \"layers\":[{{\"size\":{},\"digest\":\"sha256:{}\"}}]}}",
            config_bytes.len(),
            config_hex,
            layer_bytes.len(),
            layer_hex
        );
        let child_bytes = bytes::Bytes::from(child);
        let child_hex = sha256_hex_of(&child_bytes);
        let index = format!(
            "{{\"schemaVersion\":2,\
              \"mediaType\":\"application/vnd.oci.image.index.v1+json\",\
              \"manifests\":[{{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
              \"size\":{},\"digest\":\"sha256:{}\",\
              \"platform\":{{\"architecture\":\"amd64\",\"os\":\"linux\"}}}}]}}",
            child_bytes.len(),
            child_hex
        );
        let index_bytes = bytes::Bytes::from(index);
        let index_digest = format!("sha256:{}", sha256_hex_of(&index_bytes));

        // Source contents: the index tag (enumerated) PLUS the by-digest
        // content the walker fetches (child manifest, config, layer). Only the
        // index tag is transferred as an item.
        let index_path = "v2/app/manifests/latest".to_string();
        let mut files = std::collections::HashMap::new();
        files.insert(index_path.clone(), index_bytes.clone());
        files.insert(
            format!("v2/app/manifests/sha256:{child_hex}"),
            child_bytes.clone(),
        );
        files.insert(
            format!("v2/app/blobs/sha256:{config_hex}"),
            config_bytes.clone(),
        );
        files.insert(
            format!("v2/app/blobs/sha256:{layer_hex}"),
            layer_bytes.clone(),
        );

        transfer_one(&worker, &storage, &files, &repo_key, "docker", &index_path)
            .await
            .expect("index import must succeed and walk referenced content");

        // Index tag registered.
        let tag: Option<(String,)> = sqlx::query_as(
            "SELECT manifest_digest FROM oci_tags WHERE repository_id = $1 AND name='app' AND tag='latest'",
        )
        .bind(repo_id)
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert_eq!(tag.expect("index tag").0, index_digest);

        // Child manifest resolved by digest + bytes present.
        let child_row: Option<(String,)> = sqlx::query_as(
            "SELECT manifest_digest FROM oci_tags WHERE repository_id=$1 AND manifest_digest=$2 LIMIT 1",
        )
        .bind(repo_id)
        .bind(format!("sha256:{child_hex}"))
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert!(
            child_row.is_some(),
            "child must resolve by digest after walk"
        );
        assert!(storage
            .exists(&format!("oci-manifests/sha256:{child_hex}"))
            .await
            .unwrap());

        // Both blobs registered with real bytes (the pre-fix hollow bug had
        // oci_blobs == 0 here).
        let blob_ct: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM oci_blobs WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(blob_ct.0, 2, "config + layer registered by the walker");
        for hex in [&config_hex, &layer_hex] {
            let blob: Option<(String,)> = sqlx::query_as(
                "SELECT storage_key FROM oci_blobs WHERE repository_id=$1 AND digest=$2",
            )
            .bind(repo_id)
            .bind(format!("sha256:{hex}"))
            .fetch_optional(&pool)
            .await
            .unwrap();
            let (key,) = blob.expect("blob registered by walker");
            assert!(storage.exists(&key).await.unwrap(), "blob bytes at {key}");
        }

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    /// Fail-closed: a source that 404s a referenced layer must FAIL the item
    /// and commit NOTHING — no oci_tags, no partial oci_blobs, no artifacts row
    /// for the manifest. The whole item transaction rolls back.
    #[tokio::test]
    async fn test_docker_import_fails_closed_on_unfetchable_layer() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2457-fc", "docker").await;

        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\"}");
        let layer_bytes = bytes::Bytes::from_static(b"layer-that-source-will-404");
        let config_hex = sha256_hex_of(&config_bytes);
        let layer_hex = sha256_hex_of(&layer_bytes);
        let manifest = format!(
            "{{\"schemaVersion\":2,\
              \"mediaType\":\"application/vnd.docker.distribution.manifest.v2+json\",\
              \"config\":{{\"size\":{},\"digest\":\"sha256:{}\"}},\
              \"layers\":[{{\"size\":{},\"digest\":\"sha256:{}\"}}]}}",
            config_bytes.len(),
            config_hex,
            layer_bytes.len(),
            layer_hex
        );
        let manifest_bytes = bytes::Bytes::from(manifest);

        // Enumerate the image tag; provide config but NOT the layer -> the
        // walker's layer fetch 404s.
        let tag_path = "v2/app/manifests/latest".to_string();
        let mut files = std::collections::HashMap::new();
        files.insert(tag_path.clone(), manifest_bytes.clone());
        files.insert(
            format!("v2/app/blobs/sha256:{config_hex}"),
            config_bytes.clone(),
        );
        // layer digest intentionally absent.

        let res = transfer_one(&worker, &storage, &files, &repo_key, "docker", &tag_path).await;
        assert!(res.is_err(), "unfetchable layer must fail the item");

        // Nothing committed: no tag, no blobs, no manifest artifacts row.
        let counts: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM oci_tags WHERE repository_id=$1), \
                    (SELECT COUNT(*) FROM oci_blobs WHERE repository_id=$1), \
                    (SELECT COUNT(*) FROM artifacts WHERE repository_id=$1 AND is_deleted=false)",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            counts,
            (0, 0, 0),
            "fail-closed: the item transaction must roll back entirely"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    /// #2596: re-migration must REPAIR a hollow image, not skip it. A hollow
    /// repo has the manifest `artifacts` row present with a matching checksum
    /// but its referenced blobs missing (failed/partial first migration), so
    /// pre-fix the checksum-only duplicate check skipped the manifest, the
    /// referenced-content walker never ran, and the re-migration was a no-op.
    #[tokio::test]
    async fn test_remigration_repairs_hollow_manifest_missing_blobs() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2596-hollow", "docker").await;

        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\"}");
        let layer_bytes = bytes::Bytes::from_static(b"layer-bytes-2596-hollow");
        let config_hex = sha256_hex_of(&config_bytes);
        let layer_hex = sha256_hex_of(&layer_bytes);
        let manifest_bytes =
            bytes::Bytes::from(docker_image_manifest_json(&config_bytes, &layer_bytes));
        let manifest_hex = sha256_hex_of(&manifest_bytes);

        // Nexus tags-only layout: the source enumerates the tag manifest; the
        // blobs are only reachable by digest through the walker (#2457 shape).
        let tag_path = "v2/app/manifests/latest".to_string();
        let source_path = build_source_path(&repo_key, &tag_path);
        let mut files = std::collections::HashMap::new();
        files.insert(tag_path.clone(), manifest_bytes.clone());
        files.insert(
            format!("v2/app/blobs/sha256:{config_hex}"),
            config_bytes.clone(),
        );
        files.insert(
            format!("v2/app/blobs/sha256:{layer_hex}"),
            layer_bytes.clone(),
        );

        transfer_one(&worker, &storage, &files, &repo_key, "docker", &tag_path)
            .await
            .expect("initial import must succeed");

        // Simulate the hollow state from a failed/partial first migration:
        // manifest row + tag + refs intact, referenced blobs gone (rows AND
        // bytes) — exactly what the startup reindex flags for re-migration.
        let blob_keys: Vec<(String,)> =
            sqlx::query_as("SELECT storage_key FROM oci_blobs WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(blob_keys.len(), 2, "precondition: both blobs registered");
        for (key,) in &blob_keys {
            storage.delete(key).await.expect("delete blob bytes");
        }
        sqlx::query("DELETE FROM oci_blobs WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .unwrap();

        let expected = ExpectedChecksums {
            sha256: Some(manifest_hex.clone()),
            sha1: None,
        };

        // THE #2596 GATE: the manifest row matches by checksum, but the image
        // is hollow — the duplicate check must NOT skip it. (Pre-fix this
        // returned true and the re-migration silently did nothing.)
        let skip = worker
            .check_artifact_duplicate(
                &repo_key,
                &tag_path,
                &source_path,
                &expected,
                ConflictResolution::Skip,
                "docker",
                None,
            )
            .await
            .expect("duplicate check");
        assert!(
            !skip,
            "a hollow manifest must fall through to re-processing, not be skipped as a duplicate"
        );

        // Falling through re-runs the transfer + referenced-content walk:
        // the missing blobs must be fetched and registered again.
        transfer_one(&worker, &storage, &files, &repo_key, "docker", &tag_path)
            .await
            .expect("re-migration of the hollow manifest must succeed");

        let blobs: Vec<(String, String)> =
            sqlx::query_as("SELECT digest, storage_key FROM oci_blobs WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(blobs.len(), 2, "re-migration must restore both blobs");
        for (digest, key) in &blobs {
            assert!(
                storage.exists(key).await.unwrap(),
                "blob bytes for {digest} must be back at {key}"
            );
        }

        // Repair must not duplicate rows for the manifest artifact.
        let manifest_rows: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(manifest_rows.0, 1, "exactly one live manifest artifact row");
        let tag_rows: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM oci_tags WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(tag_rows.0, 1, "exactly one tag row after repair");

        // And now that the image is complete, the SAME check skips again —
        // idempotency for genuinely-complete records is preserved.
        let skip_after = worker
            .check_artifact_duplicate(
                &repo_key,
                &tag_path,
                &source_path,
                &expected,
                ConflictResolution::Skip,
                "docker",
                None,
            )
            .await
            .expect("duplicate check after repair");
        assert!(
            skip_after,
            "a complete manifest must still be skipped as a duplicate"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    /// #2596: the completeness gate must also catch a manifest that was
    /// imported as a plain artifact but never registered in the OCI index at
    /// all (pre-1.5.8 import, startup reindex not yet run), and an index
    /// whose child manifest is missing. Blob items keep the plain checksum
    /// skip — completeness only applies to manifests.
    #[tokio::test]
    async fn test_hollow_check_unregistered_manifest_and_missing_child() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2596-unreg", "docker").await;

        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\"}");
        let config_hex = sha256_hex_of(&config_bytes);
        let child = format!(
            "{{\"schemaVersion\":2,\
              \"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
              \"config\":{{\"size\":{},\"digest\":\"sha256:{}\"}},\
              \"layers\":[]}}",
            config_bytes.len(),
            config_hex
        );
        let child_bytes = bytes::Bytes::from(child);
        let child_hex = sha256_hex_of(&child_bytes);
        let index = format!(
            "{{\"schemaVersion\":2,\
              \"mediaType\":\"application/vnd.oci.image.index.v1+json\",\
              \"manifests\":[{{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
              \"size\":{},\"digest\":\"sha256:{}\",\
              \"platform\":{{\"architecture\":\"amd64\",\"os\":\"linux\"}}}}]}}",
            child_bytes.len(),
            child_hex
        );
        let index_bytes = bytes::Bytes::from(index);
        let index_hex = sha256_hex_of(&index_bytes);

        let index_path = "v2/multi/manifests/latest".to_string();
        let index_source_path = build_source_path(&repo_key, &index_path);
        let blob_path = format!("v2/multi/blobs/sha256:{config_hex}");
        let blob_source_path = build_source_path(&repo_key, &blob_path);
        let mut files = std::collections::HashMap::new();
        files.insert(index_path.clone(), index_bytes.clone());
        files.insert(
            format!("v2/multi/manifests/sha256:{child_hex}"),
            child_bytes.clone(),
        );
        files.insert(blob_path.clone(), config_bytes.clone());

        transfer_one(&worker, &storage, &files, &repo_key, "docker", &index_path)
            .await
            .expect("index import must succeed");
        // Import the blob as its own item too, so it has an artifacts row for
        // the blob-side duplicate check below.
        transfer_one(&worker, &storage, &files, &repo_key, "docker", &blob_path)
            .await
            .expect("blob import must succeed");

        let index_expected = ExpectedChecksums {
            sha256: Some(index_hex.clone()),
            sha1: None,
        };

        // Missing child: drop the child manifest's registration only.
        sqlx::query("DELETE FROM oci_tags WHERE repository_id = $1 AND manifest_digest = $2")
            .bind(repo_id)
            .bind(format!("sha256:{child_hex}"))
            .execute(&pool)
            .await
            .unwrap();
        let skip = worker
            .check_artifact_duplicate(
                &repo_key,
                &index_path,
                &index_source_path,
                &index_expected,
                ConflictResolution::Skip,
                "docker",
                None,
            )
            .await
            .unwrap();
        assert!(
            !skip,
            "an index whose child manifest is unregistered must be re-processed"
        );

        // Unregistered root: no oci_tags rows at all (pre-reindex state).
        sqlx::query("DELETE FROM oci_tags WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .unwrap();
        let skip = worker
            .check_artifact_duplicate(
                &repo_key,
                &index_path,
                &index_source_path,
                &index_expected,
                ConflictResolution::Skip,
                "docker",
                None,
            )
            .await
            .unwrap();
        assert!(
            !skip,
            "a manifest with no OCI registration at all must be re-processed"
        );

        // Blob items are untouched by the completeness gate: matching
        // checksum still skips.
        let skip_blob = worker
            .check_artifact_duplicate(
                &repo_key,
                &blob_path,
                &blob_source_path,
                &ExpectedChecksums {
                    sha256: Some(config_hex.clone()),
                    sha1: None,
                },
                ConflictResolution::Skip,
                "docker",
                None,
            )
            .await
            .unwrap();
        assert!(
            skip_blob,
            "blob items keep the plain checksum duplicate skip"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    /// #3533 F1: a repository migrated before the canonical-identity fix holds
    /// its manifest and blobs under legacy `<repo_key>/<source path>` rows. A
    /// re-run must (a) not treat the legacy manifest row as a duplicate of the
    /// canonical one, (b) write the canonical row, and (c) retire the legacy
    /// rows — the manifest's and every blob's — so the repository ends up
    /// exactly as a fresh import leaves it.
    #[tokio::test]
    async fn test_docker_reimport_repairs_pre_3533_legacy_rows() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig3533-fix", "docker").await;

        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\"}");
        let layer_bytes = bytes::Bytes::from_static(b"layer-bytes-3533");
        let manifest_bytes =
            bytes::Bytes::from(docker_image_manifest_json(&config_bytes, &layer_bytes));
        let manifest_hex = sha256_hex_of(&manifest_bytes);
        let config_path = format!("hello/latest/sha256__{}", sha256_hex_of(&config_bytes));
        let layer_path = format!("hello/latest/sha256__{}", sha256_hex_of(&layer_bytes));
        let manifest_path = "hello/latest/manifest.json".to_string();
        let mut files = std::collections::HashMap::new();
        files.insert(config_path.clone(), config_bytes.clone());
        files.insert(layer_path.clone(), layer_bytes.clone());
        files.insert(manifest_path.clone(), manifest_bytes.clone());

        // Seed exactly what the pre-#3533 importer wrote: one row per source
        // file under the repo-prefixed path, octet-stream, generic CAS key.
        for (path, bytes) in [
            (&config_path, &config_bytes),
            (&layer_path, &layer_bytes),
            (&manifest_path, &manifest_bytes),
        ] {
            let hex = sha256_hex_of(bytes);
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, storage_key, content_type) \
                 VALUES ($1, $2, $3, NULL, $4, $5, $6, 'application/octet-stream')",
            )
            .bind(repo_id)
            .bind(format!("{repo_key}/{path}"))
            .bind(extract_name_from_path(path))
            .bind(bytes.len() as i64)
            .bind(&hex)
            .bind(format!("legacy/{hex}"))
            .execute(&pool)
            .await
            .expect("seed legacy row");
        }

        // (a) Under Skip with a matching checksum the legacy row must NOT be
        // taken for the canonical one — that skip is what made the documented
        // remedy ("re-run the migration") a no-op.
        let skip = worker
            .check_artifact_duplicate(
                &repo_key,
                &manifest_path,
                &format!("{repo_key}/{manifest_path}"),
                &ExpectedChecksums {
                    sha256: Some(manifest_hex.clone()),
                    sha1: None,
                },
                ConflictResolution::Skip,
                "docker",
                None,
            )
            .await
            .expect("duplicate check");
        assert!(
            !skip,
            "a legacy-shaped manifest row is not a duplicate of the canonical row"
        );

        // (b) + (c)
        for path in [&config_path, &layer_path, &manifest_path] {
            transfer_one(&worker, &storage, &files, &repo_key, "docker", path)
                .await
                .unwrap_or_else(|e| panic!("transfer of {path} failed: {e}"));
        }
        let rows: Vec<(String, bool)> = sqlx::query_as(
            "SELECT path, is_deleted FROM artifacts WHERE repository_id = $1 ORDER BY path",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .expect("query artifacts");
        let live: Vec<&str> = rows
            .iter()
            .filter(|(_, deleted)| !deleted)
            .map(|(p, _)| p.as_str())
            .collect();
        assert_eq!(
            live,
            vec!["v2/hello/manifests/latest"],
            "only the canonical manifest row stays live: {rows:?}"
        );
        for path in [&config_path, &layer_path, &manifest_path] {
            let legacy = format!("{repo_key}/{path}");
            assert!(
                rows.iter().any(|(p, deleted)| *p == legacy && *deleted),
                "legacy row {legacy} must be retired: {rows:?}"
            );
        }

        // The canonical row is now a duplicate, so a further re-run skips it
        // (its referenced content is complete).
        let skip = worker
            .check_artifact_duplicate(
                &repo_key,
                &manifest_path,
                &format!("{repo_key}/{manifest_path}"),
                &ExpectedChecksums {
                    sha256: Some(manifest_hex),
                    sha1: None,
                },
                ConflictResolution::Skip,
                "docker",
                None,
            )
            .await
            .expect("duplicate check");
        assert!(
            skip,
            "the repaired canonical row is a duplicate on the next run"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// #3533 F2: an Artifactory export that carries both `manifest.json` and
    /// `list.manifest.json` under one tag folder maps both to one canonical
    /// identity. The second, different manifest must fail its item — naming
    /// both source paths and digests — instead of silently replacing the first
    /// under the shared path, and the first must be left untouched.
    #[tokio::test]
    async fn test_docker_import_rejects_second_manifest_for_same_reference() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig3533-dup", "docker").await;

        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\"}");
        let layer_bytes = bytes::Bytes::from_static(b"layer-bytes-3533-dup");
        let manifest_bytes =
            bytes::Bytes::from(docker_image_manifest_json(&config_bytes, &layer_bytes));
        let manifest_hex = sha256_hex_of(&manifest_bytes);
        // A manifest list for the SAME tag folder, different bytes.
        let list_bytes = bytes::Bytes::from(format!(
            "{{\"schemaVersion\":2,\
              \"mediaType\":\"application/vnd.docker.distribution.manifest.list.v2+json\",\
              \"manifests\":[{{\"mediaType\":\"application/vnd.docker.distribution.manifest.v2+json\",\
              \"size\":{},\"digest\":\"sha256:{manifest_hex}\",\
              \"platform\":{{\"architecture\":\"amd64\",\"os\":\"linux\"}}}}]}}",
            manifest_bytes.len()
        ));
        let list_hex = sha256_hex_of(&list_bytes);
        let config_path = format!("hello/latest/sha256__{}", sha256_hex_of(&config_bytes));
        let layer_path = format!("hello/latest/sha256__{}", sha256_hex_of(&layer_bytes));
        let manifest_path = "hello/latest/manifest.json".to_string();
        let list_path = "hello/latest/list.manifest.json".to_string();
        let mut files = std::collections::HashMap::new();
        files.insert(config_path.clone(), config_bytes.clone());
        files.insert(layer_path.clone(), layer_bytes.clone());
        files.insert(manifest_path.clone(), manifest_bytes.clone());
        files.insert(list_path.clone(), list_bytes.clone());

        // A job with both manifests enumerated as items.
        let conn_id: Uuid = sqlx::query_scalar(
            "INSERT INTO source_connections (name, url, auth_type, credentials_enc, source_type) \
             VALUES ($1, 'http://source.local', 'basic_auth', $2, 'artifactory') RETURNING id",
        )
        .bind(format!("mig3533-dup-conn-{}", Uuid::new_v4()))
        .bind(vec![1u8, 2, 3])
        .fetch_one(&pool)
        .await
        .expect("seed source connection");
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO migration_jobs (source_connection_id, job_type, config) \
             VALUES ($1, 'full', '{}') RETURNING id",
        )
        .bind(conn_id)
        .fetch_one(&pool)
        .await
        .expect("seed job");
        let manifest_item = worker
            .add_migration_item(
                job_id,
                MigrationItemType::Artifact,
                &format!("{repo_key}/{manifest_path}"),
                manifest_bytes.len() as i64,
                None,
            )
            .await
            .expect("seed manifest item");
        let list_item = worker
            .add_migration_item(
                job_id,
                MigrationItemType::Artifact,
                &format!("{repo_key}/{list_path}"),
                list_bytes.len() as i64,
                None,
            )
            .await
            .expect("seed list item");

        // Item 1 imports and completes normally.
        for path in [&config_path, &layer_path, &manifest_path] {
            transfer_one(&worker, &storage, &files, &repo_key, "docker", path)
                .await
                .unwrap_or_else(|e| panic!("transfer of {path} failed: {e}"));
        }
        worker
            .migration_service
            .complete_item(
                manifest_item,
                &format!("{repo_key}/{manifest_path}"),
                &manifest_hex,
            )
            .await
            .expect("complete manifest item");

        // Item 2 — same `(image, reference)`, different digest — must fail.
        let keys = RepoKeys {
            source: repo_key.clone(),
            target: repo_key.clone(),
        };
        let err = worker
            .transfer_artifact(
                Some(list_item),
                Arc::new(MapSource {
                    files: files.clone(),
                }),
                storage.clone(),
                &keys,
                "docker",
                &list_path,
                false,
                &ExpectedChecksums {
                    sha256: None,
                    sha1: None,
                },
                None,
            )
            .await
            .expect_err("a second, different manifest for hello:latest must fail the item");
        let msg = err.to_string();
        assert!(
            msg.contains("two different manifests for 'hello:latest'")
                && msg.contains(&manifest_path)
                && msg.contains(&list_path)
                && msg.contains(&manifest_hex)
                && msg.contains(&list_hex),
            "error must name both source paths and digests: {msg}"
        );

        // The first manifest is untouched: one live row, still its digest,
        // tag still resolving to it.
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT path, checksum_sha256 FROM artifacts \
             WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .expect("query artifacts");
        assert_eq!(
            rows,
            vec![(
                "v2/hello/manifests/latest".to_string(),
                manifest_hex.clone()
            )]
        );
        let tag_digest: (String,) = sqlx::query_as(
            "SELECT manifest_digest FROM oci_tags \
             WHERE repository_id = $1 AND name = 'hello' AND tag = 'latest'",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("query oci_tags");
        assert_eq!(tag_digest.0, format!("sha256:{manifest_hex}"));

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
        sqlx::query("DELETE FROM migration_jobs WHERE id = $1")
            .bind(job_id)
            .execute(&pool)
            .await
            .expect("cleanup job");
        sqlx::query("DELETE FROM source_connections WHERE id = $1")
            .bind(conn_id)
            .execute(&pool)
            .await
            .expect("cleanup connection");
    }

    /// F3: deleting a migrated tag then re-migrating must leave exactly one
    /// LIVE artifacts row (the tombstone resurrected) and zero orphan oci_tags.
    #[tokio::test]
    async fn test_docker_reimport_resurrects_soft_deleted_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2457-f3", "docker").await;

        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\"}");
        let config_hex = sha256_hex_of(&config_bytes);
        let manifest = format!(
            "{{\"schemaVersion\":2,\
              \"mediaType\":\"application/vnd.docker.distribution.manifest.v2+json\",\
              \"config\":{{\"size\":{},\"digest\":\"sha256:{}\"}},\"layers\":[]}}",
            config_bytes.len(),
            config_hex
        );
        let manifest_bytes = bytes::Bytes::from(manifest);
        let tag_path = "v2/app/manifests/latest".to_string();
        let mut files = std::collections::HashMap::new();
        files.insert(tag_path.clone(), manifest_bytes.clone());
        files.insert(
            format!("v2/app/blobs/sha256:{config_hex}"),
            config_bytes.clone(),
        );

        transfer_one(&worker, &storage, &files, &repo_key, "docker", &tag_path)
            .await
            .expect("first import");

        // Soft-delete the migrated manifest artifacts row (tombstone).
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true WHERE repository_id = $1 AND path LIKE '%manifests/latest'",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .unwrap();

        // Re-migrate (overwrite): the tombstone must be resurrected, not
        // left dead beneath a re-registered tag.
        transfer_one(&worker, &storage, &files, &repo_key, "docker", &tag_path)
            .await
            .expect("re-import");

        let live_manifest_rows: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id=$1 AND path LIKE '%manifests/latest' AND is_deleted=false",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            live_manifest_rows.0, 1,
            "exactly one live manifest artifact"
        );

        // No orphan oci_tags: every tag has a backing live artifacts row.
        let orphan: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM oci_tags ot WHERE ot.repository_id=$1 \
             AND NOT EXISTS (SELECT 1 FROM artifacts a WHERE a.repository_id=ot.repository_id \
                             AND 'sha256:'||a.checksum_sha256 = ot.manifest_digest AND a.is_deleted=false)",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            orphan.0, 0,
            "no orphan oci_tags after resurrecting re-import"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    /// A malformed manifest body (valid path shape, degenerate content) must
    /// fail the item — silently importing it would recreate the unpullable
    /// state this fix removes.
    #[tokio::test]
    async fn test_docker_import_rejects_malformed_manifest_body() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2457-bad", "docker").await;

        let mut files = std::collections::HashMap::new();
        files.insert(
            "broken/latest/manifest.json".to_string(),
            bytes::Bytes::from_static(b"not-json-at-all"),
        );

        let result = transfer_one(
            &worker,
            &storage,
            &files,
            &repo_key,
            "docker",
            "broken/latest/manifest.json",
        )
        .await;
        assert!(
            result.is_err(),
            "malformed manifest must fail the item, not import silently"
        );

        let tags: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM oci_tags WHERE repository_id = $1")
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("count oci_tags");
        assert_eq!(tags.0, 0);

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// A blob whose bytes do not hash to the digest in its path must fail
    /// (registering either digest would corrupt or dangle the reference).
    #[tokio::test]
    async fn test_docker_import_rejects_blob_digest_mismatch() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2457-mm", "docker").await;

        let wrong_hex = "f".repeat(64);
        let blob_path = format!("app/latest/sha256__{wrong_hex}");
        let mut files = std::collections::HashMap::new();
        files.insert(blob_path.clone(), bytes::Bytes::from_static(b"whatever"));

        let result = transfer_one(&worker, &storage, &files, &repo_key, "docker", &blob_path).await;
        assert!(
            matches!(result, Err(MigrationError::ChecksumMismatch { .. })),
            "digest mismatch must surface as ChecksumMismatch, got {result:?}"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// Regression guard: non-docker formats keep the generic import path
    /// byte-for-byte — CAS storage key, artifacts row, and NO OCI rows, even
    /// for a path that looks like a Docker layout.
    #[tokio::test]
    async fn test_non_docker_import_keeps_generic_path() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2457-gen", "generic").await;

        let body = bytes::Bytes::from_static(b"generic payload that is not oci");
        let body_hex = sha256_hex_of(&body);
        let path = "hello/latest/manifest.json";
        let mut files = std::collections::HashMap::new();
        files.insert(path.to_string(), body.clone());

        transfer_one(&worker, &storage, &files, &repo_key, "generic", path)
            .await
            .expect("generic transfer must succeed");

        // Bytes at the CAS key, exactly as before #2457.
        let cas_key = ArtifactService::storage_key_from_checksum(&body_hex);
        assert!(storage.exists(&cas_key).await.unwrap(), "CAS key populated");

        let oci_rows: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM oci_tags WHERE repository_id = $1), \
                    (SELECT COUNT(*) FROM oci_blobs WHERE repository_id = $1)",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("count oci rows");
        assert_eq!((oci_rows.0, oci_rows.1), (0, 0), "no OCI rows for generic");

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    // -----------------------------------------------------------------------
    // #3654: a Nexus raw / AK generic migration moves paths as-is.
    // -----------------------------------------------------------------------

    /// The issue's own example, end to end: a Nexus `raw` repository
    /// `applications` holding `corp/1.0/app-1.0.tgz` must import to the path
    /// `corp/1.0/app-1.0.tgz`, servable from
    /// `/api/v1/repositories/applications/download/corp/1.0/app-1.0.tgz`.
    /// Before the fix the version-less `migration_artifact_path` fallback
    /// prepended the destination repository key, so both the stored path and
    /// the download URL carried `applications/` twice.
    #[tokio::test]
    async fn test_generic_import_stores_source_path_without_repo_prefix() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };

        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(fx.storage_dir.to_str().unwrap()),
        );
        let worker = MigrationWorker::new(
            fx.pool.clone(),
            Arc::new(StorageRegistry::new(
                std::collections::HashMap::new(),
                "filesystem".to_string(),
            )),
            WorkerConfig::default(),
            CancellationToken::new(),
        );

        let body = bytes::Bytes::from_static(b"raw payload for issue 3654");
        let path = "corp/1.0/app-1.0.tgz";
        let mut files = std::collections::HashMap::new();
        files.insert(path.to_string(), body.clone());

        transfer_one(&worker, &storage, &files, &fx.repo_key, "generic", path)
            .await
            .expect("generic transfer must succeed");

        let paths: Vec<(String,)> = sqlx::query_as(
            "SELECT path FROM artifacts WHERE repository_id = $1 AND is_deleted = false \
             ORDER BY path",
        )
        .bind(fx.repo_id)
        .fetch_all(&fx.pool)
        .await
        .expect("list artifact paths");
        assert_eq!(
            paths.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
            vec![path],
            "the source-relative path must be stored verbatim, with no \
             `<repo_key>/` prefix"
        );

        // Router level: the URL the issue says it expects actually serves the
        // bytes, and the pre-fix URL is gone.
        let router = fx.router_with_auth(crate::api::handlers::repositories::download_router());
        let (status, served) = tdh::send(
            router,
            tdh::get(format!("/{}/download/{}", fx.repo_key, path)),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "GET /api/v1/repositories/{}/download/{} must serve the migrated \
             artifact",
            fx.repo_key,
            path
        );
        assert_eq!(&served[..], &body[..], "served bytes must round-trip");

        let router = fx.router_with_auth(crate::api::handlers::repositories::download_router());
        let (status, _) = tdh::send(
            router,
            tdh::get(format!(
                "/{}/download/{}/{}",
                fx.repo_key, fx.repo_key, path
            )),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::NOT_FOUND,
            "the pre-fix repo-prefixed URL must no longer resolve"
        );

        fx.teardown().await;
    }

    /// GHSA-7jgx-44vm-93pr (rv-7jgx-a N1, rv-7jgx-b NIT 1): an import is not
    /// held, but other bytes imported over a row whose upload hold is still
    /// running get a fresh hold instead of being served at once. Imports
    /// over a row with no running hold (a first import, a lapsed hold) stay
    /// unheld, as before.
    #[tokio::test]
    async fn test_import_over_a_running_upload_hold_keeps_a_hold() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        tdh::enable_proxy_quarantine(&fx.pool, fx.repo_id, 60).await;
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(fx.storage_dir.to_str().unwrap()),
        );
        let worker = MigrationWorker::new(
            fx.pool.clone(),
            Arc::new(StorageRegistry::new(
                std::collections::HashMap::new(),
                "filesystem".to_string(),
            )),
            WorkerConfig::default(),
            CancellationToken::new(),
        );
        let path = "corp/1.0/held.bin";
        let import = |body: &'static [u8]| {
            let mut files = std::collections::HashMap::new();
            files.insert(path.to_string(), bytes::Bytes::from_static(body));
            let (worker, storage, key) = (&worker, &storage, fx.repo_key.clone());
            async move {
                transfer_one(worker, storage, &files, &key, "generic", path)
                    .await
                    .expect("import");
            }
        };
        let hold = || async {
            tdh::live_hold_at(&fx.pool, fx.repo_id, path)
                .await
                .expect("the imported row")
        };
        let set_upload_hold = |id: Uuid, secs: i64| {
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = 'quarantined', \
                 quarantine_source = 'upload', \
                 quarantine_until = NOW() + make_interval(secs => $2) WHERE id = $1",
            )
            .bind(id)
            .bind(secs as f64)
            .execute(&fx.pool)
        };

        import(b"import-v1").await;
        let (id, first, _) = hold().await;
        set_upload_hold(id, 3000)
            .await
            .expect("a running upload hold");
        import(b"import-v2").await;
        let (_, over_running, until) = hold().await;
        set_upload_hold(id, -60)
            .await
            .expect("a lapsed upload hold");
        import(b"import-v3").await;
        let (_, over_lapsed, _) = hold().await;
        fx.teardown().await;

        assert_eq!(first, None, "a first import is not held");
        assert_eq!(over_running.as_deref(), Some("quarantined"));
        assert!(
            tdh::is_fresh_hour_hold(until),
            "other bytes over a running hold get a fresh window, got {until:?}"
        );
        assert_eq!(
            over_lapsed, None,
            "an import over a lapsed hold is not held"
        );
    }

    /// A Nexus npm tarball whose version is a numeric prerelease
    /// (`1.1.6-4`) must land under its real package name, show in that
    /// package's packument and download from the advertised tarball URL.
    /// Splitting the filename at its last hyphen filed it as package
    /// `@acme/acme-core-1.1.6` version `4`, invisible to npm.
    #[tokio::test]
    async fn test_npm_prerelease_import_lands_in_its_packument() {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::io::Write;
        let Some(fx) = tdh::Fixture::setup("local", "npm").await else {
            return;
        };
        let storage: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(fx.storage_dir.to_str().unwrap()),
        );
        let worker = MigrationWorker::new(
            fx.pool.clone(),
            Arc::new(StorageRegistry::new(
                std::collections::HashMap::new(),
                "filesystem".to_string(),
            )),
            WorkerConfig::default(),
            CancellationToken::new(),
        );

        let package_json = br#"{"name":"@acme/acme-core","version":"1.1.6-4"}"#;
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut header = tar::Header::new_gnu();
            header.set_size(package_json.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/package.json", &package_json[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_buf).unwrap();
        let body = bytes::Bytes::from(gz.finish().unwrap());

        let path = "@acme/acme-core/-/acme-core-1.1.6-4.tgz";
        let mut files = std::collections::HashMap::new();
        files.insert(path.to_string(), body.clone());
        transfer_one(&worker, &storage, &files, &fx.repo_key, "npm", path)
            .await
            .expect("npm transfer must succeed");

        let (name, version): (String, Option<String>) = sqlx::query_as(
            "SELECT name, version FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("one artifact row");
        assert_eq!(name, "@acme/acme-core");
        assert_eq!(version.as_deref(), Some("1.1.6-4"));

        let router = fx.router_with_auth(crate::api::handlers::npm::router());
        let (status, packument) = tdh::send(
            router,
            tdh::get(format!("/{}/@acme%2Facme-core", fx.repo_key)),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "packument");
        let packument: serde_json::Value = serde_json::from_slice(&packument).unwrap();
        let tarball = packument["versions"]["1.1.6-4"]["dist"]["tarball"]
            .as_str()
            .unwrap_or_else(|| panic!("1.1.6-4 missing from the packument: {packument}"));
        let repo_prefix = format!("/{}/", fx.repo_key);
        let tarball_path = &tarball[tarball.find(&repo_prefix).expect("repo in tarball URL")..];
        assert_eq!(
            tarball_path,
            format!("/{}/{}", fx.repo_key, path),
            "the advertised tarball URL is the npm registry path"
        );

        let router = fx.router_with_auth(crate::api::handlers::npm::router());
        let (status, served) = tdh::send(router, tdh::get(tarball_path.to_string())).await;
        assert_eq!(status, axum::http::StatusCode::OK, "tarball download");
        assert_eq!(&served[..], &body[..]);

        fx.teardown().await;
    }

    /// Repair on re-run, the way #3533 repairs a pre-fix Docker import: a
    /// legacy `<repo_key>/<path>` row must NOT count as a duplicate of the
    /// canonical `<path>` row (otherwise "re-run the migration" is a silent
    /// no-op), and it is soft-deleted once the canonical row lands. Both rows
    /// carry the same content-addressed `storage_key`, so the bytes are shared
    /// and nothing moves in storage.
    #[tokio::test]
    async fn test_generic_reimport_retires_legacy_repo_prefixed_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig3654-legacy", "generic").await;

        let body = bytes::Bytes::from_static(b"raw payload migrated before the fix");
        let body_hex = sha256_hex_of(&body);
        let path = "corp/1.0/app-1.0.tgz";
        let legacy_path = build_source_path(&repo_key, path);
        let cas_key = ArtifactService::storage_key_from_checksum(&body_hex);

        // Exactly what a pre-#3654 import left behind: the repo-prefixed path,
        // the artifact's own checksum, and the shared CAS storage key.
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
             checksum_sha256, storage_key, content_type) \
             VALUES ($1, $2, $3, $4, $5, $6, 'application/octet-stream')",
        )
        .bind(repo_id)
        .bind(&legacy_path)
        .bind("app-1.0.tgz")
        .bind(body.len() as i64)
        .bind(&body_hex)
        .bind(&cas_key)
        .execute(&pool)
        .await
        .expect("insert legacy row");
        storage
            .put(&cas_key, body.clone())
            .await
            .expect("seed CAS object");

        let expected = ExpectedChecksums {
            sha256: Some(body_hex.clone()),
            sha1: None,
        };
        assert!(
            !worker
                .check_artifact_duplicate(
                    &repo_key,
                    path,
                    &legacy_path,
                    &expected,
                    ConflictResolution::Skip,
                    "generic",
                    None,
                )
                .await
                .expect("duplicate check"),
            "a legacy repo-prefixed row must not make the re-run skip the item"
        );

        let mut files = std::collections::HashMap::new();
        files.insert(path.to_string(), body.clone());
        transfer_one(&worker, &storage, &files, &repo_key, "generic", path)
            .await
            .expect("re-import must succeed");

        let live: Vec<(String,)> = sqlx::query_as(
            "SELECT path FROM artifacts WHERE repository_id = $1 AND is_deleted = false \
             ORDER BY path",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .expect("list live rows");
        assert_eq!(
            live.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
            vec![path],
            "the canonical row is the only live one; the legacy row is retired"
        );

        let retired: (bool,) = sqlx::query_as(
            "SELECT is_deleted FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo_id)
        .bind(&legacy_path)
        .fetch_one(&pool)
        .await
        .expect("legacy row still present as a tombstone");
        assert!(
            retired.0,
            "the legacy row is soft-deleted, not hard-deleted"
        );
        // #6581: the retired row gets the per-artifact delete's remaining
        // steps (here, its ARTIFACT_DELETED audit row) once the job settles
        // its debt, and nothing is left pending.
        worker.finish_fanout_debt().await;
        let (audited, pending): (i64, i64) = sqlx::query_as(
            "SELECT \
               (SELECT COUNT(*) FROM audit_log a JOIN artifacts r ON r.id = a.resource_id \
                 WHERE a.action = 'ARTIFACT_DELETED' AND r.repository_id = $1 AND r.path = $2), \
               (SELECT COUNT(*) FROM lifecycle_sweep_fanouts WHERE repository_id = $1)",
        )
        .bind(repo_id)
        .bind(&legacy_path)
        .fetch_one(&pool)
        .await
        .expect("count audit rows and pending fan-outs");
        assert_eq!(
            audited, 1,
            "the retired legacy row is audited as deleted (#6581)"
        );
        assert_eq!(pending, 0, "the retirement's fan-out finished (#6581)");

        // Both rows are content-addressed on the same key, so retiring one
        // moves no bytes and `storage_gc_service`'s orphan predicate cannot
        // reclaim the object while the canonical row is live.
        assert!(
            storage.exists(&cas_key).await.unwrap(),
            "the shared CAS object must survive the retirement"
        );

        // The canonical row now does count as a duplicate, so a third run is
        // a no-op rather than an endless repair loop.
        assert!(
            worker
                .check_artifact_duplicate(
                    &repo_key,
                    path,
                    &legacy_path,
                    &expected,
                    ConflictResolution::Skip,
                    "generic",
                    None,
                )
                .await
                .expect("duplicate check"),
            "once the canonical row exists the item is a genuine duplicate"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// A row that merely SPELLS the legacy shape but holds different bytes is
    /// somebody's hand upload — the workaround the issue's reporter describes.
    /// It must survive a re-run untouched.
    #[tokio::test]
    async fn test_generic_reimport_keeps_unrelated_repo_prefixed_upload() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig3654-keep", "generic").await;

        let other = bytes::Bytes::from_static(b"a different artifact uploaded by hand");
        let other_hex = sha256_hex_of(&other);
        let path = "corp/1.0/app-1.0.tgz";
        let legacy_path = build_source_path(&repo_key, path);
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
             checksum_sha256, storage_key, content_type) \
             VALUES ($1, $2, $3, $4, $5, $6, 'application/octet-stream')",
        )
        .bind(repo_id)
        .bind(&legacy_path)
        .bind("app-1.0.tgz")
        .bind(other.len() as i64)
        .bind(&other_hex)
        .bind(ArtifactService::storage_key_from_checksum(&other_hex))
        .execute(&pool)
        .await
        .expect("insert unrelated row");

        let body = bytes::Bytes::from_static(b"the artifact the migration carries");
        let mut files = std::collections::HashMap::new();
        files.insert(path.to_string(), body.clone());
        transfer_one(&worker, &storage, &files, &repo_key, "generic", path)
            .await
            .expect("import must succeed");

        let live: Vec<(String,)> = sqlx::query_as(
            "SELECT path FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .expect("list live rows");
        let mut live_paths: Vec<&str> = live.iter().map(|r| r.0.as_str()).collect();
        live_paths.sort_unstable();
        let mut want = vec![legacy_path.as_str(), path];
        want.sort_unstable();
        assert_eq!(
            live_paths, want,
            "a row with different bytes at the legacy-shaped path is not a \
             pre-fix import and must be left alone"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    // -----------------------------------------------------------------------
    // #2676: packages-catalog population (decision logic, pure, no DB)
    // -----------------------------------------------------------------------

    #[test]
    fn test_catalog_entry_docker_tag_manifest() {
        let parsed = crate::services::artifact_metadata::ParsedArtifact {
            name: "manifest.json".to_string(),
            version: None,
        };
        let entry = migration_catalog_entry(
            "docker",
            "",
            &OciRole::Manifest {
                image: "org/app".to_string(),
                reference: "v1.2".to_string(),
            },
            &parsed,
        )
        .expect("tag manifest must produce a catalog entry");
        assert_eq!(entry.name, "org/app");
        assert_eq!(entry.version, "v1.2");
        assert_eq!(entry.format, "docker");
    }

    #[test]
    fn test_catalog_entry_skips_digest_manifests_and_blobs() {
        let parsed = crate::services::artifact_metadata::ParsedArtifact {
            name: "manifest.json".to_string(),
            version: None,
        };
        // A digest-addressed child manifest is not a user-facing version
        // (mirrors the live push path's tag-only filter).
        assert_eq!(
            migration_catalog_entry(
                "docker",
                "",
                &OciRole::Manifest {
                    image: "app".to_string(),
                    reference: format!("sha256:{}", "a".repeat(64)),
                },
                &parsed,
            ),
            None
        );
        // Layer/config blobs never surface in the catalog.
        assert_eq!(
            migration_catalog_entry(
                "docker",
                "",
                &OciRole::Blob {
                    digest: format!("sha256:{}", "b".repeat(64)),
                },
                &parsed,
            ),
            None
        );
    }

    #[test]
    fn test_catalog_entry_non_oci_formats() {
        let parsed = crate::services::artifact_metadata::ParsedArtifact {
            name: "MyPackage".to_string(),
            version: Some("1.0.0".to_string()),
        };
        // Version recovered => catalog row under the parsed identity, with
        // the format key lowercased.
        let entry = migration_catalog_entry("NuGet", "", &OciRole::NotOci, &parsed)
            .expect("versioned non-OCI artifact must produce a catalog entry");
        assert_eq!(entry.name, "MyPackage");
        assert_eq!(entry.version, "1.0.0");
        assert_eq!(entry.format, "nuget");

        // No version => no catalog row (`packages.version` is NOT NULL and a
        // version-less blob is not a package release).
        let unversioned = crate::services::artifact_metadata::ParsedArtifact {
            name: "blob.bin".to_string(),
            version: None,
        };
        assert_eq!(
            migration_catalog_entry("generic", "blob.bin", &OciRole::NotOci, &unversioned),
            None
        );

        // #4691: Maven/Gradle catalog names are `groupId:artifactId` at the
        // directory version, read from the path (the parser only recovers the
        // artifactId), exactly as a live `mvn deploy` registers them.
        let jar = crate::services::artifact_metadata::ParsedArtifact {
            name: "guava".to_string(),
            version: Some("31.1-jre".to_string()),
        };
        let jar_path = "com/google/guava/guava/31.1-jre/guava-31.1-jre.jar";
        for format in ["maven", "Maven", "gradle"] {
            let entry = migration_catalog_entry(format, jar_path, &OciRole::NotOci, &jar)
                .unwrap_or_else(|| panic!("{format} jar must produce a catalog entry"));
            assert_eq!(entry.name, "com.google.guava:guava", "{format}");
            assert_eq!(entry.version, "31.1-jre", "{format}");
            assert_eq!(entry.format, format.to_lowercase());
        }
        // Sidecars and the repository metadata document are not packages.
        for path in [
            "com/google/guava/guava/31.1-jre/guava-31.1-jre.jar.sha1",
            "com/google/guava/guava/maven-metadata.xml",
        ] {
            assert_eq!(
                migration_catalog_entry("maven", path, &OciRole::NotOci, &jar),
                None,
                "{path}"
            );
        }
        // SBT/Ivy layouts are not Maven GAV paths: still skipped.
        assert_eq!(
            migration_catalog_entry("sbt", jar_path, &OciRole::NotOci, &jar),
            None
        );

        // #2784: Go modules are non-OCI and carry a version, so they get a
        // catalog row under the recovered `(module, version)` identity.
        let go_parsed = crate::services::artifact_metadata::ParsedArtifact {
            name: "github.com/gorilla/mux".to_string(),
            version: Some("v1.8.0".to_string()),
        };
        let go_entry = migration_catalog_entry("go", "", &OciRole::NotOci, &go_parsed)
            .expect("versioned go module must produce a catalog entry");
        assert_eq!(go_entry.name, "github.com/gorilla/mux");
        assert_eq!(go_entry.version, "v1.8.0");
        assert_eq!(go_entry.format, "go");
    }

    // -----------------------------------------------------------------------
    // #2676: packages-catalog population on import (DB-gated via try_pool)
    // -----------------------------------------------------------------------

    /// Count the catalog rows for a repository:
    /// `(packages rows, package_versions rows)`.
    async fn catalog_counts(pool: &sqlx::PgPool, repo_id: Uuid) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM packages WHERE repository_id = $1), \
                    (SELECT COUNT(*) FROM package_versions pv \
                     JOIN packages p ON p.id = pv.package_id \
                     WHERE p.repository_id = $1)",
        )
        .bind(repo_id)
        .fetch_one(pool)
        .await
        .expect("count catalog rows")
    }

    /// The single `(name, version)` catalog row for a repository, if any.
    async fn single_catalog_row(pool: &sqlx::PgPool, repo_id: Uuid) -> Option<(String, String)> {
        sqlx::query_as(
            "SELECT p.name, pv.version FROM packages p \
             JOIN package_versions pv ON pv.package_id = p.id \
             WHERE p.repository_id = $1",
        )
        .bind(repo_id)
        .fetch_optional(pool)
        .await
        .expect("query catalog")
    }

    /// Delete the test repository row (cascades to artifacts + catalog rows).
    async fn cleanup_repo(pool: &sqlx::PgPool, repo_id: Uuid) {
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(pool)
            .await
            .expect("cleanup repo");
    }

    /// A migrated NuGet package must land in `packages`/`package_versions`
    /// (the tables the web UI's Packages tab reads) exactly like a live
    /// `nuget push`, and re-running the migration must not duplicate rows.
    /// Pre-fix, the import wrote only `artifacts` and the tab stayed empty.
    #[tokio::test]
    async fn test_nuget_import_populates_package_catalog() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2676-nuget", "nuget").await;

        let path = "MyPackage/1.0.0/MyPackage.1.0.0.nupkg";
        let mut files = std::collections::HashMap::new();
        files.insert(
            path.to_string(),
            bytes::Bytes::from_static(b"fake nupkg bytes"),
        );

        transfer_one(&worker, &storage, &files, &repo_key, "nuget", path)
            .await
            .expect("nuget transfer must succeed");

        assert_eq!(
            single_catalog_row(&pool, repo_id).await,
            Some(("MyPackage".to_string(), "1.0.0".to_string())),
            "migrated nuget package must appear in the packages catalog"
        );

        // Re-import (migration re-run) must be idempotent: same single row.
        transfer_one(&worker, &storage, &files, &repo_key, "nuget", path)
            .await
            .expect("nuget re-import must succeed");
        assert_eq!(
            catalog_counts(&pool, repo_id).await,
            (1, 1),
            "re-running the migration must not duplicate catalog rows"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// Same guarantee for Helm: the chart identity parsed from
    /// `<name>-<version>.tgz` must land in the packages catalog.
    #[tokio::test]
    async fn test_helm_import_populates_package_catalog() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2676-helm", "helm").await;

        let path = "mychart-1.2.3.tgz";
        let mut files = std::collections::HashMap::new();
        files.insert(
            path.to_string(),
            bytes::Bytes::from_static(b"not a real tgz - metadata extraction is best-effort"),
        );

        transfer_one(&worker, &storage, &files, &repo_key, "helm", path)
            .await
            .expect("helm transfer must succeed");

        assert_eq!(
            single_catalog_row(&pool, repo_id).await,
            Some(("mychart".to_string(), "1.2.3".to_string())),
            "migrated helm chart must appear in the packages catalog"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    // -----------------------------------------------------------------------
    // #3927: migrated Maven coordinates must feed maven-metadata.xml
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_source_generated_index_cran_2525() {
        for path in [
            "src/contrib/PACKAGES",
            "src/contrib/PACKAGES.gz",
            "src/contrib/PACKAGES.rds",
            "bin/windows/contrib/4.3/PACKAGES",
        ] {
            assert!(is_source_generated_index("cran", path), "{path}");
        }
        assert!(!is_source_generated_index(
            "cran",
            "src/contrib/dplyr_1.1.4.tar.gz"
        ));
        // Only CRAN: a generic repository's file called PACKAGES is content.
        assert!(!is_source_generated_index(
            "generic",
            "src/contrib/PACKAGES"
        ));
    }

    #[test]
    fn test_migration_maven_metadata_shape_3927() {
        let meta = migration_maven_metadata("maven", "com/example/lib/1.2.0/lib-1.2.0-sources.jar")
            .expect("a Maven artifact path yields coordinates");
        assert_eq!(meta["groupId"], "com.example");
        assert_eq!(meta["artifactId"], "lib");
        assert_eq!(meta["version"], "1.2.0");
        assert_eq!(meta["extension"], "jar");
        assert_eq!(meta["classifier"], "sources");

        let pom = migration_maven_metadata("MAVEN", "com/example/lib/1.2.0/lib-1.2.0.pom")
            .expect("case-insensitive format match");
        assert_eq!(pom["extension"], "pom");
        assert!(pom.get("classifier").is_none());
    }

    #[test]
    fn test_migration_maven_metadata_skips_sidecars_and_other_formats_3927() {
        // The metadata document itself would otherwise parse as version `lib`.
        assert!(migration_maven_metadata("maven", "com/example/lib/maven-metadata.xml").is_none());
        assert!(
            migration_maven_metadata("maven", "com/example/lib/maven-metadata.xml.sha1").is_none()
        );
        assert!(
            migration_maven_metadata("maven", "com/example/lib/1.0/lib-1.0.jar.sha1").is_none()
        );
        assert!(migration_maven_metadata("maven", "com/example/lib/1.0/lib-1.0.jar.asc").is_none());
        // Too short to be group/artifact/version/file.
        assert!(migration_maven_metadata("maven", "lib/1.0/lib-1.0.jar").is_none());
        assert!(migration_maven_metadata("npm", "com/example/lib/1.0/lib-1.0.jar").is_none());
    }

    /// The versions `maven-metadata.xml` generation reads for one GA: the
    /// same predicate as `handlers::maven::load_maven_metadata_entry`.
    async fn maven_metadata_versions(
        pool: &sqlx::PgPool,
        repo_id: Uuid,
        group_id: &str,
        artifact_id: &str,
    ) -> Vec<String> {
        let mut versions: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT a.version FROM artifacts a \
             JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 AND a.is_deleted = false \
               AND am.format = 'maven' \
               AND am.metadata->>'groupId' = $2 \
               AND am.metadata->>'artifactId' = $3 \
               AND a.version IS NOT NULL",
        )
        .bind(repo_id)
        .bind(group_id)
        .bind(artifact_id)
        .fetch_all(pool)
        .await
        .expect("query maven metadata versions");
        versions.sort();
        versions
    }

    /// #3927: after migrating a Maven repository, the dynamic
    /// `maven-metadata.xml` generator must see every imported version, so
    /// LATEST/RELEASE resolve against the migrated repository instead of
    /// falling through. Pre-fix the importer wrote no `artifact_metadata` row
    /// for Maven files, the generator found no versions and answered 404.
    #[tokio::test]
    async fn test_maven_import_feeds_metadata_generation_3927() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig3927-maven", "maven").await;

        let paths = [
            "com/example/lib/1.0.0/lib-1.0.0.pom",
            "com/example/lib/1.0.0/lib-1.0.0.jar",
            "com/example/lib/1.1.0/lib-1.1.0.jar",
            "com/example/lib/1.1.0/lib-1.1.0.jar.sha1",
            "com/example/lib/maven-metadata.xml",
        ];
        let mut files = std::collections::HashMap::new();
        for p in paths {
            files.insert(p.to_string(), bytes::Bytes::from(format!("bytes of {p}")));
        }
        for p in paths {
            transfer_one(&worker, &storage, &files, &repo_key, "maven", p)
                .await
                .unwrap_or_else(|e| panic!("maven transfer of {p} must succeed: {e}"));
        }

        assert_eq!(
            maven_metadata_versions(&pool, repo_id, "com.example", "lib").await,
            vec!["1.0.0".to_string(), "1.1.0".to_string()],
            "every migrated version must be visible to maven-metadata.xml generation"
        );

        // Sidecars and the source's own metadata document carry no GAV row.
        let sidecar_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts a \
             JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 \
               AND (a.path LIKE '%.sha1' OR a.path LIKE '%maven-metadata.xml')",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("count sidecar metadata rows");
        assert_eq!(
            sidecar_rows, 0,
            "sidecars must not be recorded as coordinates"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// The Maven import paths every #4691 test transfers: two versions of one
    /// module, plus a checksum sidecar and the source's own metadata document,
    /// which are not packages.
    const MAVEN_4691_PATHS: [&str; 5] = [
        "com/example/lib/1.0.0/lib-1.0.0.pom",
        "com/example/lib/1.0.0/lib-1.0.0.jar",
        "com/example/lib/1.1.0/lib-1.1.0.jar",
        "com/example/lib/1.1.0/lib-1.1.0.jar.sha1",
        "com/example/lib/maven-metadata.xml",
    ];

    async fn import_maven_4691(
        worker: &MigrationWorker,
        storage: &Arc<dyn StorageBackend>,
        repo_key: &str,
    ) {
        let mut files = std::collections::HashMap::new();
        for p in MAVEN_4691_PATHS {
            files.insert(p.to_string(), bytes::Bytes::from(format!("bytes of {p}")));
        }
        for p in MAVEN_4691_PATHS {
            transfer_one(worker, storage, &files, repo_key, "maven", p)
                .await
                .unwrap_or_else(|e| panic!("maven transfer of {p} must succeed: {e}"));
        }
    }

    /// Every `(package name, version)` catalog row of a repository, sorted.
    async fn catalog_rows(pool: &sqlx::PgPool, repo_id: Uuid) -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT p.name, pv.version FROM packages p \
             JOIN package_versions pv ON pv.package_id = p.id \
             WHERE p.repository_id = $1 ORDER BY p.name, pv.version",
        )
        .bind(repo_id)
        .fetch_all(pool)
        .await
        .expect("list catalog rows")
    }

    fn maven_4691_expected_rows() -> Vec<(String, String)> {
        vec![
            ("com.example:lib".to_string(), "1.0.0".to_string()),
            ("com.example:lib".to_string(), "1.1.0".to_string()),
        ]
    }

    /// #4691: a Maven repository migrated from Nexus must show its packages on
    /// the Packages tab, which reads `packages`/`package_versions`. Pre-fix the
    /// importer skipped the catalog for the whole Maven family, so a migrated
    /// repository with every file stored listed no packages at all. The rows
    /// must use the `groupId:artifactId` name a live `mvn deploy` registers,
    /// skip sidecars and `maven-metadata.xml`, and stay single on a re-run.
    #[tokio::test]
    async fn test_maven_import_populates_package_catalog_4691() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig4691-maven", "maven").await;

        import_maven_4691(&worker, &storage, &repo_key).await;
        assert_eq!(
            catalog_rows(&pool, repo_id).await,
            maven_4691_expected_rows(),
            "every migrated Maven version must appear in the packages catalog \
             under groupId:artifactId"
        );

        import_maven_4691(&worker, &storage, &repo_key).await;
        assert_eq!(
            catalog_counts(&pool, repo_id).await,
            (1, 2),
            "re-running the migration must not duplicate catalog rows"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// #4691 recovery: a repository imported before the fix has `artifacts`
    /// rows and an empty catalog. `POST /api/v1/admin/packages/backfill`
    /// (`PackageService::backfill_catalog`, #3659) must rebuild exactly the
    /// rows a fixed import writes, so operators can repair it in place without
    /// re-running the migration.
    #[tokio::test]
    async fn test_maven_catalog_backfill_repairs_pre_fix_import_4691() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig4691-backfill", "maven").await;

        import_maven_4691(&worker, &storage, &repo_key).await;
        // Reproduce a pre-fix import: the files are in, the catalog is empty.
        sqlx::query("DELETE FROM packages WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("clear catalog");
        assert_eq!(catalog_counts(&pool, repo_id).await, (0, 0));

        crate::services::package_service::PackageService::new(pool.clone())
            .backfill_catalog(Some(repo_id))
            .await
            .expect("catalog backfill");
        assert_eq!(
            catalog_rows(&pool, repo_id).await,
            maven_4691_expected_rows(),
            "the backfill must restore the migrated Maven versions"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// Mock Maven source for the #3927 job-level test: one repository of
    /// `(directory, filename)` entries, each served with fixed bytes and no
    /// advertised digests (so a re-run treats them as duplicates).
    struct MavenSource {
        repo_key: String,
        files: Vec<(&'static str, &'static str)>,
    }

    #[async_trait::async_trait]
    impl crate::services::source_registry::SourceRegistry for MavenSource {
        async fn ping(
            &self,
        ) -> Result<bool, crate::services::artifactory_client::ArtifactoryError> {
            Ok(true)
        }
        async fn get_version(
            &self,
        ) -> Result<
            crate::services::artifactory_client::SystemVersionResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            unimplemented!("not called by process_job")
        }
        async fn list_repositories(
            &self,
        ) -> Result<
            Vec<crate::services::artifactory_client::RepositoryListItem>,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(vec![mk_source_repo(&self.repo_key, "LOCAL", "maven2")])
        }
        async fn list_artifacts(
            &self,
            repo_key: &str,
            offset: i64,
            limit: i64,
        ) -> Result<
            crate::services::artifactory_client::AqlResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            use crate::services::artifactory_client::{AqlRange, AqlResponse, AqlResult};
            let start = (offset.max(0) as usize).min(self.files.len());
            let end = start
                .saturating_add(limit.max(0) as usize)
                .min(self.files.len());
            let results: Vec<AqlResult> = self.files[start..end]
                .iter()
                .map(|(dir, name)| AqlResult {
                    possible_duplicate: false,
                    repo: repo_key.to_string(),
                    path: (*dir).to_string(),
                    name: (*name).to_string(),
                    size: Some(3),
                    created: None,
                    modified: None,
                    last_downloaded: None,
                    sha256: None,
                    actual_sha1: None,
                })
                .collect();
            let page = results.len() as i64;
            Ok(AqlResponse {
                incomplete: false,
                results,
                range: AqlRange {
                    start_pos: offset,
                    end_pos: offset + page,
                    total: page,
                },
            })
        }
        async fn download_artifact(
            &self,
            _repo_key: &str,
            _path: &str,
        ) -> Result<bytes::Bytes, crate::services::artifactory_client::ArtifactoryError> {
            Ok(bytes::Bytes::from_static(b"jar"))
        }
        async fn get_properties(
            &self,
            _repo_key: &str,
            _path: &str,
        ) -> Result<
            crate::services::artifactory_client::PropertiesResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(crate::services::artifactory_client::PropertiesResponse {
                properties: None,
                uri: None,
            })
        }
        fn source_type(&self) -> &'static str {
            "maven-mock"
        }
    }

    /// A one-file Maven source whose listing carries source dates (#6519),
    /// changeable between runs.
    struct DatedSource {
        repo_key: String,
        dates: std::sync::Mutex<(Option<String>, Option<String>)>,
    }

    impl DatedSource {
        const DIR: &'static str = "com/example/dated/1.0.0";
        const NAME: &'static str = "dated-1.0.0.jar";

        fn set(&self, created: Option<&str>, last_downloaded: Option<&str>) {
            *self.dates.lock().expect("dates lock") =
                (created.map(String::from), last_downloaded.map(String::from));
        }
    }

    #[async_trait::async_trait]
    impl crate::services::source_registry::SourceRegistry for DatedSource {
        async fn ping(
            &self,
        ) -> Result<bool, crate::services::artifactory_client::ArtifactoryError> {
            Ok(true)
        }
        async fn get_version(
            &self,
        ) -> Result<
            crate::services::artifactory_client::SystemVersionResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            unimplemented!("not called by process_job")
        }
        async fn list_repositories(
            &self,
        ) -> Result<
            Vec<crate::services::artifactory_client::RepositoryListItem>,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(vec![mk_source_repo(&self.repo_key, "LOCAL", "maven2")])
        }
        async fn list_artifacts(
            &self,
            repo_key: &str,
            offset: i64,
            _limit: i64,
        ) -> Result<
            crate::services::artifactory_client::AqlResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            use crate::services::artifactory_client::{AqlRange, AqlResponse, AqlResult};
            let (created, last_downloaded) = self.dates.lock().expect("dates lock").clone();
            let results = if offset == 0 {
                vec![AqlResult {
                    possible_duplicate: false,
                    repo: repo_key.to_string(),
                    path: Self::DIR.to_string(),
                    name: Self::NAME.to_string(),
                    size: Some(3),
                    created,
                    modified: None,
                    last_downloaded,
                    sha256: None,
                    actual_sha1: None,
                }]
            } else {
                Vec::new()
            };
            let page = results.len() as i64;
            Ok(AqlResponse {
                incomplete: false,
                results,
                range: AqlRange {
                    start_pos: offset,
                    end_pos: offset + page,
                    total: 1,
                },
            })
        }
        async fn download_artifact(
            &self,
            _repo_key: &str,
            _path: &str,
        ) -> Result<bytes::Bytes, crate::services::artifactory_client::ArtifactoryError> {
            Ok(bytes::Bytes::from_static(b"jar"))
        }
        async fn get_properties(
            &self,
            _repo_key: &str,
            _path: &str,
        ) -> Result<
            crate::services::artifactory_client::PropertiesResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(crate::services::artifactory_client::PropertiesResponse {
                properties: None,
                uri: None,
            })
        }
        fn source_type(&self) -> &'static str {
            "dated-mock"
        }
    }

    /// `(created_at, updated_at)` of the dated artifact and its marker rows'
    /// `downloaded_at`.
    async fn source_dates_state(
        pool: &sqlx::PgPool,
        repo_id: Uuid,
    ) -> (
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
        Vec<chrono::DateTime<chrono::Utc>>,
    ) {
        let (id, created, updated): (Uuid, _, _) = sqlx::query_as(
            "SELECT id, created_at, updated_at FROM artifacts \
             WHERE repository_id = $1 AND path LIKE '%dated-1.0.0.jar'",
        )
        .bind(repo_id)
        .fetch_one(pool)
        .await
        .expect("dated artifact row");
        let markers = sqlx::query_scalar(
            "SELECT downloaded_at FROM download_statistics \
             WHERE artifact_id = $1 AND user_agent = $2",
        )
        .bind(id)
        .bind(SOURCE_LAST_DOWNLOADED_AGENT)
        .fetch_all(pool)
        .await
        .expect("marker rows");
        (created, updated, markers)
    }

    async fn rerun_job(pool: &sqlx::PgPool, conn_id: Uuid, repo_key: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO migration_jobs (source_connection_id, job_type, config) \
             VALUES ($1, 'full', $2) RETURNING id",
        )
        .bind(conn_id)
        .bind(serde_json::json!({ "include_repos": [repo_key] }))
        .fetch_one(pool)
        .await
        .expect("seed re-run job")
    }

    async fn dated_destination(pool: &sqlx::PgPool, repo_key: &str, dir: &std::path::Path) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO repositories (key, name, storage_path, repo_type, format, is_public) \
             VALUES ($1, $1, $2, 'local', 'maven'::repository_format, true) RETURNING id",
        )
        .bind(repo_key)
        .bind(dir.to_str().expect("utf-8 tempdir"))
        .fetch_one(pool)
        .await
        .expect("seed maven destination")
    }

    /// #6519 through `process_job` with `import_source_timestamps`: the source
    /// creation date lands in `created_at`, `updated_at` stays the import
    /// time, and the last download becomes one marker row. A delta run moves
    /// that row forward through the duplicate-skip path instead of adding one.
    #[tokio::test]
    async fn test_job_imports_source_timestamps_when_asked_6519() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "mig6519-on").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_id = dated_destination(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;
        let source = Arc::new(DatedSource {
            repo_key: repo_key.clone(),
            dates: Default::default(),
        });
        source.set(
            Some("2020-01-02T03:04:05.000Z"),
            Some("2024-05-06T00:00:00Z"),
        );
        let config = WorkerConfig {
            throttle_delay_ms: 0,
            import_source_timestamps: true,
            ..WorkerConfig::default()
        };
        let at = |raw: &str| chrono::DateTime::parse_from_rfc3339(raw).unwrap().to_utc();

        let started = chrono::Utc::now();
        run_job_with_source(&pool, job_id, source.clone(), config.clone()).await;
        let (created, updated, markers) = source_dates_state(&pool, repo_id).await;
        assert_eq!(created, at("2020-01-02T03:04:05Z"));
        assert!(
            updated >= started - chrono::Duration::seconds(5),
            "{updated}"
        );
        assert_eq!(markers, vec![at("2024-05-06T00:00:00Z")]);

        // Delta run: an older creation date and a newer download in the source.
        source.set(Some("2019-01-01T00:00:00Z"), Some("2025-01-01T00:00:00Z"));
        let rerun = rerun_job(&pool, conn_id, &repo_key).await;
        approve_test_destination(&pool, rerun, &repo_key).await;
        run_job_with_source(&pool, rerun, source.clone(), config.clone()).await;
        let (created, _, markers) = source_dates_state(&pool, repo_id).await;
        assert_eq!(created, at("2019-01-01T00:00:00Z"));
        assert_eq!(
            markers,
            vec![at("2025-01-01T00:00:00Z")],
            "moved, not added"
        );

        // An older download and a later creation date move nothing.
        source.set(Some("2021-01-01T00:00:00Z"), Some("2023-01-01T00:00:00Z"));
        let third = rerun_job(&pool, conn_id, &repo_key).await;
        approve_test_destination(&pool, third, &repo_key).await;
        run_job_with_source(&pool, third, source, config).await;
        let (created, _, markers) = source_dates_state(&pool, repo_id).await;
        assert_eq!(created, at("2019-01-01T00:00:00Z"));
        assert_eq!(markers, vec![at("2025-01-01T00:00:00Z")]);

        for id in [rerun, third] {
            let _ = sqlx::query("DELETE FROM migration_jobs WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        cleanup_repo(&pool, repo_id).await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// #6519: without the flag a job keeps today's behaviour, import-time
    /// dates and no marker row, whatever the source lists.
    #[tokio::test]
    async fn test_job_keeps_import_time_without_the_flag_6519() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "mig6519-off").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_id = dated_destination(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;
        let source = Arc::new(DatedSource {
            repo_key: repo_key.clone(),
            dates: Default::default(),
        });
        source.set(Some("2020-01-02T03:04:05Z"), Some("2024-05-06T00:00:00Z"));
        let config = WorkerConfig {
            throttle_delay_ms: 0,
            ..WorkerConfig::default()
        };

        let started = chrono::Utc::now();
        run_job_with_source(&pool, job_id, source, config).await;
        let (created, _, markers) = source_dates_state(&pool, repo_id).await;
        assert!(
            created >= started - chrono::Duration::seconds(5),
            "{created}"
        );
        assert!(markers.is_empty());

        cleanup_repo(&pool, repo_id).await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// #6519: a future source date is clamped to now, and a row the migration
    /// did not write keeps its own dates.
    #[tokio::test]
    async fn test_source_timestamps_clamp_and_skip_native_rows_6519() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (mut worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig6519-clamp", "maven").await;
        worker.config.import_source_timestamps = true;
        let path = format!("{}/{}", DatedSource::DIR, DatedSource::NAME);
        let mut files = std::collections::HashMap::new();
        files.insert(path.clone(), bytes::Bytes::from_static(b"jar"));
        transfer_one(&worker, &storage, &files, &repo_key, "maven", &path)
            .await
            .expect("maven transfer must succeed");
        let listed =
            |created: &str, downloaded: &str| crate::services::artifactory_client::AqlResult {
                possible_duplicate: false,
                repo: repo_key.clone(),
                path: DatedSource::DIR.to_string(),
                name: DatedSource::NAME.to_string(),
                size: Some(3),
                created: Some(created.to_string()),
                modified: None,
                last_downloaded: Some(downloaded.to_string()),
                sha256: None,
                actual_sha1: None,
            };

        worker
            .import_source_timestamps(
                &repo_key,
                "maven",
                &path,
                None,
                &listed("2999-01-01T00:00:00Z", "2999-01-01T00:00:00Z"),
            )
            .await;
        let (created, _, markers) = source_dates_state(&pool, repo_id).await;
        // The database clock, give or take a minute of skew from this host.
        let near_now =
            |at: chrono::DateTime<chrono::Utc>| (at - chrono::Utc::now()).num_seconds().abs() < 60;
        assert!(near_now(created), "{created}");
        assert_eq!(markers.len(), 1);
        assert!(near_now(markers[0]), "{markers:?}");
        // A source date still in the future does not move the clamped marker
        // on the next run, so a re-run over it writes nothing
        let marker_version = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT ds.xmin::text FROM download_statistics ds \
                 JOIN artifacts a ON a.id = ds.artifact_id WHERE a.repository_id = $1",
            )
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("marker version")
        };
        let before_rerun = marker_version().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        worker
            .import_source_timestamps(
                &repo_key,
                "maven",
                &path,
                None,
                &listed("2999-01-01T00:00:00Z", "2999-01-01T00:00:00Z"),
            )
            .await;
        assert_eq!(
            marker_version().await,
            before_rerun,
            "a future date is clamped once"
        );

        let native_path = "com/example/dated/1.0.0/native-1.0.0.jar";
        let native: (Uuid, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, origin) \
             VALUES ($1, $2, 'native', 3, repeat('a', 64), 'application/java-archive', $2, \
             '{\"kind\":\"hosted\"}'::jsonb) RETURNING id, created_at",
        )
        .bind(repo_id)
        .bind(native_path)
        .fetch_one(&pool)
        .await
        .expect("seed a native row");
        worker
            .import_source_timestamps(
                &repo_key,
                "maven",
                native_path,
                None,
                &listed("2001-01-01T00:00:00Z", "2002-01-01T00:00:00Z"),
            )
            .await;
        let (created_after, markers_after): (chrono::DateTime<chrono::Utc>, i64) = sqlx::query_as(
            "SELECT a.created_at, (SELECT COUNT(*) FROM download_statistics ds \
                 WHERE ds.artifact_id = a.id) FROM artifacts a WHERE a.id = $1",
        )
        .bind(native.0)
        .fetch_one(&pool)
        .await
        .expect("native row");
        assert_eq!(
            created_after, native.1,
            "a native row keeps its creation date"
        );
        assert_eq!(markers_after, 0);

        cleanup_repo(&pool, repo_id).await;
    }

    /// A re-run whose source dates match what is stored writes nothing (the
    /// row keeps its `xmin`), and conda rows are never re-dated (CEP 47)
    #[tokio::test]
    async fn test_source_timestamps_rerun_writes_nothing_and_skip_conda_6519() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (mut worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig6519-rerun", "maven").await;
        worker.config.import_source_timestamps = true;
        let path = format!("{}/{}", DatedSource::DIR, DatedSource::NAME);
        let mut files = std::collections::HashMap::new();
        files.insert(path.clone(), bytes::Bytes::from_static(b"jar"));
        transfer_one(&worker, &storage, &files, &repo_key, "maven", &path)
            .await
            .expect("maven transfer must succeed");
        let listed = crate::services::artifactory_client::AqlResult {
            possible_duplicate: false,
            repo: repo_key.clone(),
            path: DatedSource::DIR.to_string(),
            name: DatedSource::NAME.to_string(),
            size: Some(3),
            created: Some("2001-01-01T00:00:00Z".to_string()),
            modified: None,
            last_downloaded: Some("2002-01-01T00:00:00Z".to_string()),
            sha256: None,
            actual_sha1: None,
        };
        let versions = || async {
            sqlx::query_as::<_, (String, Option<String>)>(
                "SELECT a.xmin::text, (SELECT ds.xmin::text FROM download_statistics ds \
                     WHERE ds.artifact_id = a.id) FROM artifacts a \
                 WHERE a.repository_id = $1 AND a.is_deleted = false",
            )
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("row versions")
        };

        let before = versions().await;
        worker
            .import_source_timestamps(&repo_key, "maven", &path, None, &listed)
            .await;
        let first = versions().await;
        worker
            .import_source_timestamps(&repo_key, "maven", &path, None, &listed)
            .await;
        let second = versions().await;

        // A migrated row in a conda repository, listed with a mixed-case type
        let (conda_worker, _cs, _ct, conda_id, conda_key) =
            setup_repo_for_import(&pool, "mig6519-conda", "conda").await;
        let mut conda_worker = conda_worker;
        conda_worker.config.import_source_timestamps = true;
        let conda_path = "linux-64/dated-1.0-0.conda";
        let conda_row: (Uuid, String) = sqlx::query_as(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, origin) \
             VALUES ($1, $2, 'dated', 3, repeat('c', 64), 'application/octet-stream', $2, \
             '{\"kind\":\"migration\"}'::jsonb) RETURNING id, xmin::text",
        )
        .bind(conda_id)
        .bind(conda_path)
        .fetch_one(&pool)
        .await
        .expect("seed a migrated conda row");
        conda_worker
            .import_source_timestamps(&conda_key, "Conda", conda_path, None, &listed)
            .await;
        let conda_after: (String, i64) = sqlx::query_as(
            "SELECT a.xmin::text, (SELECT COUNT(*) FROM download_statistics ds \
                 WHERE ds.artifact_id = a.id) FROM artifacts a WHERE a.id = $1",
        )
        .bind(conda_row.0)
        .fetch_one(&pool)
        .await
        .expect("conda row");
        cleanup_repo(&pool, repo_id).await;
        cleanup_repo(&pool, conda_id).await;

        assert_eq!(
            conda_after,
            (conda_row.1, 0),
            "a conda target is left as it is, whatever the source's case"
        );
        assert_ne!(first, before, "the first import writes the dates");
        assert!(first.1.is_some(), "and the marker row");
        assert_eq!(second, first, "an unchanged re-run writes nothing");
    }

    /// The indexed count skips the imported marker but keeps a real download
    /// sent without a User-Agent (a NULL `user_agent`), and a date before the
    /// floor is dropped instead of making the row look old
    #[tokio::test]
    async fn test_source_timestamps_index_count_and_floor_6519() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (mut worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig6519-count", "maven").await;
        worker.config.import_source_timestamps = true;
        let path = format!("{}/{}", DatedSource::DIR, DatedSource::NAME);
        let mut files = std::collections::HashMap::new();
        files.insert(path.clone(), bytes::Bytes::from_static(b"jar"));
        transfer_one(&worker, &storage, &files, &repo_key, "maven", &path)
            .await
            .expect("maven transfer must succeed");
        let listed =
            |created: &str, downloaded: &str| crate::services::artifactory_client::AqlResult {
                possible_duplicate: false,
                repo: repo_key.clone(),
                path: DatedSource::DIR.to_string(),
                name: DatedSource::NAME.to_string(),
                size: Some(3),
                created: Some(created.to_string()),
                modified: None,
                last_downloaded: Some(downloaded.to_string()),
                sha256: None,
                actual_sha1: None,
            };

        let (_, imported_at, _) = source_dates_state(&pool, repo_id).await;
        worker
            .import_source_timestamps(
                &repo_key,
                "maven",
                &path,
                None,
                &listed("1970-01-01T00:00:00Z", "0001-01-01T00:00:00Z"),
            )
            .await;
        let (created, _, markers) = source_dates_state(&pool, repo_id).await;
        let floored = (created, markers);

        worker
            .import_source_timestamps(
                &repo_key,
                "maven",
                &path,
                None,
                &listed("2020-01-01T00:00:00Z", "2024-01-01T00:00:00Z"),
            )
            .await;
        sqlx::query(
            "INSERT INTO download_statistics (artifact_id, user_agent, downloaded_at) \
             SELECT id, NULL, NOW() FROM artifacts WHERE repository_id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("seed a download without a User-Agent");
        let count_on = worker
            .migrated_index_row(repo_id, &path)
            .await
            .expect("index row")
            .expect("live row")
            .download_count;
        worker.config.import_source_timestamps = false;
        let count_off = worker
            .migrated_index_row(repo_id, &path)
            .await
            .expect("index row")
            .expect("live row")
            .download_count;
        cleanup_repo(&pool, repo_id).await;

        assert_eq!(
            floored,
            (imported_at, vec![]),
            "dates before the floor are dropped"
        );
        assert_eq!(count_on, 1, "the marker is left out, the NULL agent kept");
        assert_eq!(count_off, 0);
    }

    /// #3927 end to end through `process_job`: the first run records the
    /// coordinates; a repository left without them (the pre-fix state) is
    /// repaired by simply running the job again, through the job loop's real
    /// duplicate-skip path, without re-transferring anything.
    #[tokio::test]
    async fn test_maven_job_rerun_repairs_missing_coordinates_3927() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "mvn-3927").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_id: Uuid = sqlx::query_scalar(
            "INSERT INTO repositories (key, name, storage_path, repo_type, format, is_public) \
             VALUES ($1, $1, $2, 'local', 'maven'::repository_format, true) RETURNING id",
        )
        .bind(&repo_key)
        .bind(tmp.path().to_str().expect("utf-8 tempdir"))
        .fetch_one(&pool)
        .await
        .expect("seed maven destination");
        approve_test_destination(&pool, job_id, &repo_key).await;

        let source = Arc::new(MavenSource {
            repo_key: repo_key.clone(),
            files: vec![
                ("com/example/lib/1.0.0", "lib-1.0.0.jar"),
                ("com/example/lib/1.1.0", "lib-1.1.0.jar"),
            ],
        });
        let config = WorkerConfig {
            throttle_delay_ms: 0,
            ..WorkerConfig::default()
        };

        run_job_with_source(&pool, job_id, source.clone(), config.clone()).await;
        let expected = vec!["1.0.0".to_string(), "1.1.0".to_string()];
        assert_eq!(
            maven_metadata_versions(&pool, repo_id, "com.example", "lib").await,
            expected,
            "the first run records the coordinates"
        );

        // Pre-fix state: rows present, coordinates missing.
        sqlx::query(
            "DELETE FROM artifact_metadata WHERE artifact_id IN \
             (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("strip coordinates");

        let rerun_id: Uuid = sqlx::query_scalar(
            "INSERT INTO migration_jobs (source_connection_id, job_type, config) \
             VALUES ($1, 'full', $2) RETURNING id",
        )
        .bind(conn_id)
        .bind(serde_json::json!({ "include_repos": [repo_key.as_str()] }))
        .fetch_one(&pool)
        .await
        .expect("seed re-run job");
        approve_test_destination(&pool, rerun_id, &repo_key).await;
        run_job_with_source(&pool, rerun_id, source, config).await;

        let (completed, skipped): (i32, i32) = sqlx::query_as(
            "SELECT completed_items, skipped_items FROM migration_jobs WHERE id = $1",
        )
        .bind(rerun_id)
        .fetch_one(&pool)
        .await
        .expect("read re-run counters");
        assert_eq!((completed, skipped), (0, 2), "the re-run transfers nothing");
        assert_eq!(
            maven_metadata_versions(&pool, repo_id, "com.example", "lib").await,
            expected,
            "the re-run's duplicate-skip path backfills the coordinates"
        );

        let _ = sqlx::query("DELETE FROM migration_jobs WHERE id = $1")
            .bind(rerun_id)
            .execute(&pool)
            .await;
        cleanup_repo(&pool, repo_id).await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// #3927: a repository migrated before the fix has artifact rows but no
    /// Maven coordinates. Re-running the job skips those items as duplicates;
    /// the skip path must backfill the coordinates so the repair needs no
    /// re-transfer, and must leave an existing row alone.
    #[tokio::test]
    async fn test_maven_remigration_backfills_missing_coordinates_3927() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig3927-repair", "maven").await;

        let path = "org/acme/tool/2.0.0/tool-2.0.0.jar";
        let mut files = std::collections::HashMap::new();
        files.insert(path.to_string(), bytes::Bytes::from_static(b"tool jar"));
        transfer_one(&worker, &storage, &files, &repo_key, "maven", path)
            .await
            .expect("maven transfer must succeed");

        // Simulate the pre-fix state: the row exists, its coordinates do not.
        sqlx::query(
            "DELETE FROM artifact_metadata WHERE artifact_id IN \
             (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("strip coordinates");
        assert!(maven_metadata_versions(&pool, repo_id, "org.acme", "tool")
            .await
            .is_empty());

        worker
            .repair_migrated_maven_metadata(&repo_key, "maven", path)
            .await;
        assert_eq!(
            maven_metadata_versions(&pool, repo_id, "org.acme", "tool").await,
            vec!["2.0.0".to_string()],
            "the duplicate-skip path must backfill the missing coordinates"
        );

        // A second pass is a no-op: the row is not rewritten or duplicated.
        worker
            .repair_migrated_maven_metadata(&repo_key, "maven", path)
            .await;
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifact_metadata am \
             JOIN artifacts a ON a.id = am.artifact_id WHERE a.repository_id = $1",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("count metadata rows");
        assert_eq!(rows, 1);

        cleanup_repo(&pool, repo_id).await;
    }

    /// #2525: a migrated CRAN source package lands at the native
    /// `<name>/<version>/<name>_<version>.tar.gz` path with its coordinates,
    /// in the packages catalog; a binary keeps its source path.
    #[tokio::test]
    async fn test_cran_import_uses_native_layout_2525() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2525-cran", "cran").await;

        let src = "src/contrib/Archive/dplyr/dplyr_1.1.3.tar.gz";
        let bin = "bin/windows/contrib/4.3/dplyr_1.1.3.zip";
        let mut files = std::collections::HashMap::new();
        files.insert(src.to_string(), bytes::Bytes::from_static(b"src tarball"));
        files.insert(bin.to_string(), bytes::Bytes::from_static(b"win binary"));
        for p in [src, bin] {
            transfer_one(&worker, &storage, &files, &repo_key, "cran", p)
                .await
                .unwrap_or_else(|e| panic!("cran transfer of {p} must succeed: {e}"));
        }

        let mut rows: Vec<(String, String, Option<String>)> =
            sqlx::query_as("SELECT path, name, version FROM artifacts WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_all(&pool)
                .await
                .expect("query rows");
        rows.sort();
        assert_eq!(
            rows,
            vec![
                (bin.to_string(), "dplyr_1.1.3.zip".to_string(), None),
                (
                    "dplyr/1.1.3/dplyr_1.1.3.tar.gz".to_string(),
                    "dplyr".to_string(),
                    Some("1.1.3".to_string())
                ),
            ]
        );
        assert_eq!(
            single_catalog_row(&pool, repo_id).await,
            Some(("dplyr".to_string(), "1.1.3".to_string()))
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// A minimal, valid `.deb` (ar: `debian-binary`, `control.tar.gz`,
    /// `data.tar.gz`) whose control file names `package`/`version`/`arch`.
    fn test_deb(package: &str, version: &str, arch: &str) -> bytes::Bytes {
        fn ar_member(out: &mut Vec<u8>, name: &str, content: &[u8]) {
            let header = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                name,
                0,
                0,
                0,
                "100644",
                content.len()
            );
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(content);
            if content.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
            let mut builder = tar::Builder::new(Vec::new());
            for (name, body) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, name, *body)
                    .expect("append");
            }
            let tar_bytes = builder.into_inner().expect("tar bytes");
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            std::io::Write::write_all(&mut enc, &tar_bytes).expect("gzip");
            enc.finish().expect("gzip finish")
        }
        let control = format!(
            "Package: {package}\nVersion: {version}\nArchitecture: {arch}\n\
             Maintainer: Test <test@example.local>\nSection: utils\n\
             Description: {package} from the migration test\n"
        );
        let mut deb = b"!<arch>\n".to_vec();
        ar_member(&mut deb, "debian-binary", b"2.0\n");
        ar_member(
            &mut deb,
            "control.tar.gz",
            &tar_gz(&[("./control", control.as_bytes())]),
        );
        ar_member(&mut deb, "data.tar.gz", &tar_gz(&[]));
        bytes::Bytes::from(deb)
    }

    /// #4657: a Debian repository migrated from Artifactory imported its files
    /// but no packages. Two `.deb`s, one in the conventional
    /// `pool/<component>/` layout and one at Artifactory's "Set Me Up" path
    /// directly under `pool/`, must both produce catalog rows, a `debian`
    /// control document, and an entry in the rendered `Packages` index.
    #[tokio::test]
    async fn test_debian_import_registers_packages_4657() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig4657-deb", "debian").await;

        let conventional = "pool/main/h/hello/hello_1.0-1_amd64.deb";
        let set_me_up = "pool/world_2.0_all.deb";
        let mut files = std::collections::HashMap::new();
        files.insert(
            conventional.to_string(),
            test_deb("hello", "1.0-1", "amd64"),
        );
        files.insert(set_me_up.to_string(), test_deb("world", "2.0", "all"));
        for p in [conventional, set_me_up] {
            transfer_one(&worker, &storage, &files, &repo_key, "debian", p)
                .await
                .unwrap_or_else(|e| panic!("debian transfer of {p} must succeed: {e}"));
        }

        let mut catalog: Vec<(String, String)> = sqlx::query_as(
            "SELECT p.name, pv.version FROM packages p \
             JOIN package_versions pv ON pv.package_id = p.id \
             WHERE p.repository_id = $1 ORDER BY p.name",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .expect("query catalog");
        catalog.sort();
        assert_eq!(
            catalog,
            vec![
                ("hello".to_string(), "1.0-1".to_string()),
                ("world".to_string(), "2.0".to_string()),
            ],
            "both migrated .debs must be in the packages catalog"
        );

        let documents: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifact_metadata am \
             JOIN artifacts a ON a.id = am.artifact_id \
             WHERE a.repository_id = $1 AND am.format = 'debian' \
               AND am.metadata->>'component' = 'main'",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("count control documents");
        assert_eq!(documents, 2, "each .deb carries its control document");

        let packages =
            crate::api::handlers::debian::render_packages_index(&pool, repo_id, "main", "amd64")
                .await
                .expect("render Packages");
        assert!(packages.contains("Package: hello\n"), "{packages}");
        assert!(packages.contains("Package: world\n"), "{packages}");
        assert!(
            packages.contains("Description: hello from the migration test"),
            "the control file, not just the file name, feeds the index: {packages}"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// #4657: a repository imported before the fix has the `.deb` rows but no
    /// control documents or catalog rows. Re-running the job must register
    /// them instead of skipping the items as duplicates.
    #[tokio::test]
    async fn test_debian_remigration_registers_previously_imported_debs_4657() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig4657-rerun", "debian").await;
        let path = "pool/main/h/hello/hello_1.0-1_amd64.deb";
        let body = test_deb("hello", "1.0-1", "amd64");
        let mut files = std::collections::HashMap::new();
        files.insert(path.to_string(), body.clone());
        transfer_one(&worker, &storage, &files, &repo_key, "debian", path)
            .await
            .expect("first import");
        // Pre-fix state: the row exists, nothing else does.
        sqlx::query(
            "DELETE FROM artifact_metadata WHERE artifact_id IN \
             (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("strip metadata");
        sqlx::query("DELETE FROM packages WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("strip catalog");

        let keys = RepoKeys {
            source: repo_key.clone(),
            target: repo_key.clone(),
        };
        let run = || async {
            let mut c = (0i32, 0i32, 0i32, 0i64);
            worker
                .process_single_artifact(
                    Uuid::new_v4(),
                    Arc::new(MapSource {
                        files: files.clone(),
                    }),
                    storage.clone(),
                    &keys,
                    "debian",
                    path,
                    path,
                    body.len() as i64,
                    ExpectedChecksums {
                        sha256: None,
                        sha1: None,
                    },
                    ConflictResolution::Skip,
                    false,
                    &mut c.0,
                    &mut c.1,
                    &mut c.2,
                    &mut c.3,
                    None,
                )
                .await
                .expect("process_single_artifact");
            c
        };
        let counters = run().await;
        assert_eq!(
            (counters.0, counters.1, counters.2),
            (1, 0, 0),
            "an unregistered .deb is re-imported, not skipped"
        );
        assert_eq!(
            single_catalog_row(&pool, repo_id).await,
            Some(("hello".to_string(), "1.0-1".to_string()))
        );

        // Once registered, a further re-run skips it as before.
        let again = run().await;
        assert_eq!((again.0, again.1, again.2), (0, 0, 1));

        cleanup_repo(&pool, repo_id).await;
    }

    /// #6197: formats whose stored destination path differs from the source
    /// path (e.g. Nexus PyPI `packages/<name>/<ver>/<file>` stored as
    /// `<name>/<ver>/<file>`) must still match in `check_artifact_duplicate`
    /// under `ConflictResolution::Skip`.
    #[tokio::test]
    async fn test_pypi_reimport_skips_with_conflict_resolution_skip_6197() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig6197-pypi", "pypi").await;
        let source_rel = "packages/example-pkg/1.1.0/example-pkg-1.1.0.tar.gz";
        let body = bytes::Bytes::from_static(b"pypi-sdist-payload");
        let body_hex = sha256_hex_of(&body);
        let mut files = std::collections::HashMap::new();
        files.insert(source_rel.to_string(), body.clone());

        transfer_one(&worker, &storage, &files, &repo_key, "pypi", source_rel)
            .await
            .expect("first import");

        let keys = RepoKeys {
            source: repo_key.clone(),
            target: repo_key.clone(),
        };
        let mut counters = (0i32, 0i32, 0i32, 0i64);
        worker
            .process_single_artifact(
                Uuid::new_v4(),
                Arc::new(MapSource { files }),
                storage,
                &keys,
                "pypi",
                source_rel,
                &build_source_path(&repo_key, source_rel),
                body.len() as i64,
                ExpectedChecksums {
                    sha256: Some(body_hex),
                    sha1: None,
                },
                ConflictResolution::Skip,
                false,
                &mut counters.0,
                &mut counters.1,
                &mut counters.2,
                &mut counters.3,
                None,
            )
            .await
            .expect("process_single_artifact");
        assert_eq!(
            (counters.0, counters.1, counters.2),
            (0, 0, 1),
            "re-running with ConflictResolution::Skip must skip existing rewritten-path artifacts"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    #[test]
    fn test_debian_destination_path_component_4740() {
        let ubuntu_layout = "pool/h/hello/hello_1.0-1_amd64.deb";
        // The source's `deb.component` decides when present.
        assert_eq!(
            debian_destination_path(ubuntu_layout, Some("contrib")),
            "pool/contrib/h/hello/hello_1.0-1_amd64.deb"
        );
        assert_eq!(
            debian_destination_path(
                "pool/contrib/h/hello/hello_1.0-1_amd64.deb",
                Some("contrib")
            ),
            "pool/contrib/h/hello/hello_1.0-1_amd64.deb",
            "a path already under the component keeps it"
        );
        assert_eq!(
            debian_destination_path("pool/hello_1.0-1_amd64.deb", Some("contrib")),
            "pool/contrib/hello_1.0-1_amd64.deb"
        );
        // Without it, the `pool/<letter>/<name>/` layout (Nexus apt, an
        // Ubuntu pool mirror) has no component segment and files under main,
        // where the letter used to become the component.
        for (src, dst) in [
            (ubuntu_layout, "pool/main/h/hello/hello_1.0-1_amd64.deb"),
            (
                "pool/libz/libzstd1/libzstd1_1.5_amd64.deb",
                "pool/main/libz/libzstd1/libzstd1_1.5_amd64.deb",
            ),
        ] {
            assert_eq!(debian_destination_path(src, None), dst, "{src}");
            assert_eq!(migration_destination_path("debian", src), dst, "{src}");
            assert_eq!(duplicate_lookup_path("debian", src, None), dst, "{src}");
        }
        // A real component segment still decides without the property.
        for kept in [
            "pool/main/h/hello/hello_1.0-1_amd64.deb",
            "pool/universe/libz/libzstd1/libzstd1_1.5_amd64.deb",
            "pool/contrib/x_2_all.udeb",
        ] {
            assert_eq!(debian_destination_path(kept, None), kept);
        }
        // Non-package files and other formats are untouched.
        assert_eq!(
            debian_destination_path("pool/h/hello/hello_1.0.orig.tar.gz", Some("contrib")),
            "pool/h/hello/hello_1.0.orig.tar.gz"
        );
        assert_eq!(
            duplicate_lookup_path("generic", ubuntu_layout, Some("contrib")),
            ubuntu_layout
        );
    }

    #[test]
    fn test_debian_component_from_properties_4740() {
        let props = |vals: &[&str]| {
            std::collections::HashMap::from([(
                "deb.component".to_string(),
                vals.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            )])
        };
        assert_eq!(
            debian_component_from_properties(&props(&["contrib"])),
            Some("contrib".to_string())
        );
        assert_eq!(
            debian_component_from_properties(&props(&["../x", " non-free "])),
            Some("non-free".to_string()),
            "an unusable value is skipped, not turned into a path"
        );
        assert_eq!(
            debian_component_from_properties(&props(&["a/b", ".."])),
            None
        );
        assert_eq!(
            debian_component_from_properties(&std::collections::HashMap::new()),
            None
        );
    }

    /// A [`MapSource`] whose items carry Artifactory properties.
    struct PropertiesSource {
        files: std::collections::HashMap<String, bytes::Bytes>,
        properties: std::collections::HashMap<String, Vec<String>>,
    }

    #[async_trait::async_trait]
    impl crate::services::source_registry::SourceRegistry for PropertiesSource {
        async fn ping(
            &self,
        ) -> Result<bool, crate::services::artifactory_client::ArtifactoryError> {
            Ok(true)
        }
        async fn get_version(
            &self,
        ) -> Result<
            crate::services::artifactory_client::SystemVersionResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            unimplemented!()
        }
        async fn list_repositories(
            &self,
        ) -> Result<
            Vec<crate::services::artifactory_client::RepositoryListItem>,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(vec![])
        }
        async fn list_artifacts(
            &self,
            _repo_key: &str,
            _offset: i64,
            _limit: i64,
        ) -> Result<
            crate::services::artifactory_client::AqlResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            unimplemented!()
        }
        async fn download_artifact(
            &self,
            repo_key: &str,
            path: &str,
        ) -> Result<bytes::Bytes, crate::services::artifactory_client::ArtifactoryError> {
            MapSource {
                files: self.files.clone(),
            }
            .download_artifact(repo_key, path)
            .await
        }
        async fn get_properties(
            &self,
            _repo_key: &str,
            _path: &str,
        ) -> Result<
            crate::services::artifactory_client::PropertiesResponse,
            crate::services::artifactory_client::ArtifactoryError,
        > {
            Ok(crate::services::artifactory_client::PropertiesResponse {
                properties: Some(self.properties.clone()),
                uri: None,
            })
        }
        fn source_type(&self) -> &'static str {
            "artifactory"
        }
    }

    /// #4740: a `.deb` in the `pool/<letter>/<name>/` layout was filed under
    /// the letter as its component. With `deb.component` on the source item
    /// it lands in that component; without it, in `main`.
    #[tokio::test]
    async fn test_debian_migration_takes_component_from_deb_component_4740() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig4740", "debian").await;
        let keys = RepoKeys {
            source: repo_key.clone(),
            target: repo_key.clone(),
        };
        let hello = "pool/h/hello/hello_1.0-1_amd64.deb";
        let world = "pool/w/world/world_2.0_all.deb";

        for (path, body, properties) in [
            (
                hello,
                test_deb("hello", "1.0-1", "amd64"),
                std::collections::HashMap::from([(
                    "deb.component".to_string(),
                    vec!["contrib".to_string()],
                )]),
            ),
            (
                world,
                test_deb("world", "2.0", "all"),
                std::collections::HashMap::new(),
            ),
        ] {
            let source = PropertiesSource {
                files: std::collections::HashMap::from([(path.to_string(), body)]),
                properties,
            };
            let component = worker
                .debian_component(&source, &repo_key, "debian", path)
                .await;
            worker
                .transfer_artifact(
                    None,
                    Arc::new(source),
                    storage.clone(),
                    &keys,
                    "debian",
                    path,
                    false,
                    &ExpectedChecksums {
                        sha256: None,
                        sha1: None,
                    },
                    component.as_deref(),
                )
                .await
                .expect("transfer .deb");
        }

        let mut rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT a.path, am.metadata->>'component' FROM artifacts a \
             LEFT JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 AND a.is_deleted = false",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .expect("read rows");
        rows.sort();
        assert_eq!(
            rows,
            vec![
                (
                    "pool/contrib/h/hello/hello_1.0-1_amd64.deb".to_string(),
                    Some("contrib".to_string())
                ),
                (
                    "pool/main/w/world/world_2.0_all.deb".to_string(),
                    Some("main".to_string())
                ),
            ]
        );
        let contrib =
            crate::api::handlers::debian::render_packages_index(&pool, repo_id, "contrib", "amd64")
                .await
                .expect("render contrib Packages");
        assert!(contrib.contains("Package: hello\n"), "{contrib}");
        let main =
            crate::api::handlers::debian::render_packages_index(&pool, repo_id, "main", "amd64")
                .await
                .expect("render main Packages");
        assert!(main.contains("Package: world\n"), "{main}");

        cleanup_repo(&pool, repo_id).await;
    }

    #[test]
    fn test_debian_destination_path_4657() {
        // Already in the indexed `pool/<component>/` layout: unchanged.
        for kept in [
            "pool/main/h/hello/hello_1.0-1_amd64.deb",
            "pool/contrib/x_2_all.udeb",
            "pool/main/n/nginx/nginx_1.0.orig.tar.gz",
            "README.txt",
        ] {
            assert_eq!(debian_destination_path(kept, None), kept);
            assert_eq!(migration_destination_path("debian", kept), kept);
        }
        // Artifactory "Set Me Up" layout and arbitrary paths move under main.
        for (src, dst) in [
            ("pool/world_2.0_all.deb", "pool/main/world_2.0_all.deb"),
            (
                "focal/world_2.0_all.deb",
                "pool/main/focal/world_2.0_all.deb",
            ),
            ("/world_2.0_all.deb", "pool/main/world_2.0_all.deb"),
        ] {
            assert_eq!(debian_destination_path(src, None), dst, "{src}");
            assert_eq!(migration_destination_path("debian", src), dst, "{src}");
        }
    }

    #[test]
    fn test_is_source_generated_index_debian_4657() {
        for path in [
            "dists/focal/InRelease",
            "dists/focal/Release",
            "dists/focal/Release.gpg",
            "dists/focal/main/binary-amd64/Packages.gz",
            "dists/focal/main/binary-amd64/by-hash/SHA256/08f0458b1ab9085e7b167251ff1fde1e",
        ] {
            assert!(is_source_generated_index("debian", path), "{path}");
        }
        assert!(!is_source_generated_index(
            "debian",
            "pool/main/h/hello/hello_1.0-1_amd64.deb"
        ));
        assert!(!is_source_generated_index(
            "generic",
            "dists/focal/InRelease"
        ));
    }

    /// #3925: a migrated `.rpm` must carry the header metadata the native and
    /// generic upload paths record, so the dynamically rendered repodata
    /// advertises its summary and dependencies, not just a filename.
    #[tokio::test]
    async fn test_rpm_import_records_header_metadata_3925() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig3925-rpm", "rpm").await;

        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/ak-meta-test-1.0-1.noarch.rpm");
        let bytes = std::fs::read(&fixture).expect("read rpm fixture");
        let path = "Packages/a/ak-meta-test-1.0-1.noarch.rpm";
        let mut files = std::collections::HashMap::new();
        files.insert(path.to_string(), bytes::Bytes::from(bytes));
        transfer_one(&worker, &storage, &files, &repo_key, "rpm", path)
            .await
            .expect("rpm transfer must succeed");

        let meta: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT am.metadata FROM artifacts a \
             JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 AND am.format = 'rpm'",
        )
        .bind(repo_id)
        .fetch_optional(&pool)
        .await
        .expect("query rpm metadata");
        let meta = meta.expect("the migrated .rpm must have a header-metadata row");
        assert_eq!(meta["name"], "ak-meta-test", "{meta}");
        assert!(
            meta.get(crate::api::handlers::rpm::RPM_REPODATA_KEY)
                .is_some(),
            "the repodata block is recorded: {meta}"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// Docker: importing a tagged image manifest must create a catalog row
    /// `<image>@<tag>` sized from the manifest's config+layers (mirroring the
    /// live manifest-PUT), while the by-digest blobs the walker fetches must
    /// NOT create rows of their own.
    #[tokio::test]
    async fn test_docker_import_populates_package_catalog() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2676-docker", "docker").await;

        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\"}");
        let layer_bytes = bytes::Bytes::from_static(b"layer-bytes-2676");
        let config_hex = sha256_hex_of(&config_bytes);
        let layer_hex = sha256_hex_of(&layer_bytes);
        let manifest = docker_image_manifest_json(&config_bytes, &layer_bytes);
        let manifest_bytes = bytes::Bytes::from(manifest);

        // Nexus layout: only the tag is enumerated; the walker fetches the
        // config/layer blobs by digest.
        let manifest_path = "v2/hello/manifests/latest".to_string();
        let mut files = std::collections::HashMap::new();
        files.insert(manifest_path.clone(), manifest_bytes.clone());
        files.insert(
            format!("v2/hello/blobs/sha256:{config_hex}"),
            config_bytes.clone(),
        );
        files.insert(
            format!("v2/hello/blobs/sha256:{layer_hex}"),
            layer_bytes.clone(),
        );

        transfer_one(
            &worker,
            &storage,
            &files,
            &repo_key,
            "docker",
            &manifest_path,
        )
        .await
        .expect("docker manifest import must succeed");

        let row: Option<(String, String, i64)> = sqlx::query_as(
            "SELECT p.name, pv.version, pv.size_bytes FROM packages p \
             JOIN package_versions pv ON pv.package_id = p.id \
             WHERE p.repository_id = $1",
        )
        .bind(repo_id)
        .fetch_optional(&pool)
        .await
        .expect("query catalog");
        let (name, version, size) =
            row.expect("migrated docker tag must appear in the packages catalog");
        assert_eq!(name, "hello");
        assert_eq!(version, "latest");
        assert_eq!(
            size,
            (config_bytes.len() + layer_bytes.len()) as i64,
            "catalog size must be config+layers, like the live push path"
        );

        // Exactly one catalog row: the walked-in blobs and the digest child
        // content must not surface as packages.
        assert_eq!(catalog_counts(&pool, repo_id).await, (1, 1));

        cleanup_repo(&pool, repo_id).await;
    }

    /// #2784: a migrated Go module must recover its `(module, version)`
    /// identity from the GOPROXY `<module>/@v/<version>.zip` layout, land in
    /// `artifacts` under the canonical module path (not the raw filename),
    /// AND appear in `packages`/`package_versions` so the Packages tab shows
    /// it. Pre-fix, Go fell through to the filename-as-name/no-version
    /// fallback, so no catalog row was ever written. Re-import stays at one
    /// row (idempotency).
    #[tokio::test]
    async fn test_go_import_populates_package_catalog() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2784-go", "go").await;

        // The `.zip` is the module payload; the module path carries slashes
        // and a case-escaped segment (`!azure` == `Azure`).
        let path = "github.com/!azure/azure-sdk-for-go/@v/v1.8.0.zip";
        let mut files = std::collections::HashMap::new();
        files.insert(
            path.to_string(),
            bytes::Bytes::from_static(b"fake go module zip bytes"),
        );

        transfer_one(&worker, &storage, &files, &repo_key, "go", path)
            .await
            .expect("go module transfer must succeed");

        // Catalog row uses the decoded module path + version.
        assert_eq!(
            single_catalog_row(&pool, repo_id).await,
            Some((
                "github.com/Azure/azure-sdk-for-go".to_string(),
                "v1.8.0".to_string()
            )),
            "migrated go module must appear in the packages catalog"
        );

        // Artifact row is stored under the canonical module identity, not the
        // raw `v1.8.0.zip` filename.
        let artifact: (String, Option<String>) = sqlx::query_as(
            "SELECT name, version FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("query artifact");
        assert_eq!(artifact.0, "github.com/Azure/azure-sdk-for-go");
        assert_eq!(artifact.1, Some("v1.8.0".to_string()));

        // Re-import (migration re-run) must be idempotent: same single row.
        transfer_one(&worker, &storage, &files, &repo_key, "go", path)
            .await
            .expect("go re-import must succeed");
        assert_eq!(
            catalog_counts(&pool, repo_id).await,
            (1, 1),
            "re-running the migration must not duplicate catalog rows"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// #2784: the `.mod` and `.info` sidecars of a Go module share the same
    /// `(module, version)`, so they upsert onto the same catalog row rather
    /// than each creating their own — mirroring how a real GOPROXY module is
    /// a single logical release across its three files.
    #[tokio::test]
    async fn test_go_import_sidecars_share_one_catalog_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (worker, storage, _tmp, repo_id, repo_key) =
            setup_repo_for_import(&pool, "mig2784-gomod", "go").await;

        let base = "example.com/foo/bar/@v/v0.1.0";
        let mut files = std::collections::HashMap::new();
        for ext in ["zip", "mod", "info"] {
            files.insert(
                format!("{base}.{ext}"),
                bytes::Bytes::from(format!("payload-{ext}")),
            );
        }
        for ext in ["zip", "mod", "info"] {
            transfer_one(
                &worker,
                &storage,
                &files,
                &repo_key,
                "go",
                &format!("{base}.{ext}"),
            )
            .await
            .unwrap_or_else(|e| panic!("go {ext} transfer failed: {e}"));
        }

        assert_eq!(
            single_catalog_row(&pool, repo_id).await,
            Some(("example.com/foo/bar".to_string(), "v0.1.0".to_string())),
        );
        assert_eq!(
            catalog_counts(&pool, repo_id).await,
            (1, 1),
            "the three sidecar files of one Go release must share one catalog row"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    // -----------------------------------------------------------------------
    // #3498: the interruption/finalization exits name what actually stopped
    // the run (DB-gated via try_pool)
    // -----------------------------------------------------------------------

    /// Per-test log capture: a thread-local subscriber collecting every
    /// event's fields as `name=value` lines. The observable #3498 fixes is a
    /// LOG LINE (a real user cancel was logged "Migration paused by user"),
    /// so the tests must assert on what was logged, not only on row state —
    /// the row state was already correct before the fix.
    ///
    /// Thread-local (`set_default`) + the default current-thread
    /// `#[tokio::test]` runtime keeps capture scoped to one test even when
    /// the suite runs in parallel.
    #[derive(Clone, Default)]
    struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl LogCapture {
        fn install(&self) -> crate::api::handlers::test_db_helpers::CaptureGuard {
            use tracing_subscriber::layer::SubscriberExt;
            crate::api::handlers::test_db_helpers::set_capture_default(
                tracing_subscriber::registry().with(self.clone()),
            )
        }
        fn contains(&self, needle: &str) -> bool {
            self.0.lock().unwrap().iter().any(|l| l.contains(needle))
        }
        fn dump(&self) -> String {
            self.0.lock().unwrap().join("\n")
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogCapture {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Fields<'a>(&'a mut String);
            impl tracing::field::Visit for Fields<'_> {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    use std::fmt::Write;
                    let _ = write!(self.0, "{}={} ", field.name(), value);
                }
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    use std::fmt::Write;
                    let _ = write!(self.0, "{}={:?} ", field.name(), value);
                }
            }
            let mut line = String::new();
            event.record(&mut Fields(&mut line));
            self.0.lock().unwrap().push(line);
        }
    }

    /// #3498 boundary: a job the operator CANCELLED through the API (a pure
    /// status write — production retains no handle to the worker's token)
    /// must be logged as a cancel. Pre-fix, `halt_on_interrupt` keyed the log
    /// on the never-cancelled token and every real cancel was logged
    /// "Migration paused by user" — both assertions here fail on the parent
    /// commit.
    #[tokio::test]
    async fn test_api_cancel_is_logged_as_cancel_not_pause_3498() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let capture = LogCapture::default();
        let _guard = capture.install();

        let (job_id, conn_id, status, _finished) = run_single_repo_job(
            &pool,
            "cancel-log-src",
            MockInterrupt::JobStatus("cancelled"),
        )
        .await;

        assert_eq!(status, "cancelled", "sanity: the row keeps the cancel");
        assert!(
            capture.contains("Migration cancelled by user"),
            "a real (API) cancel must be logged as a cancel; got:\n{}",
            capture.dump()
        );
        assert!(
            !capture.contains("Migration paused by user"),
            "a real (API) cancel must not be logged as a pause; got:\n{}",
            capture.dump()
        );

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// #3498 control: a job the operator PAUSED is still logged as a pause —
    /// what stops a fix that logs every interruption as a cancel from
    /// passing the boundary test above.
    #[tokio::test]
    async fn test_api_pause_is_still_logged_as_pause_3498() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let capture = LogCapture::default();
        let _guard = capture.install();

        let (job_id, conn_id, status, _finished) =
            run_single_repo_job(&pool, "pause-log-src", MockInterrupt::JobStatus("paused")).await;

        assert_eq!(status, "paused", "sanity: the row keeps the pause");
        assert!(
            capture.contains("Migration paused by user"),
            "a pause must still be logged as a pause; got:\n{}",
            capture.dump()
        );
        assert!(
            !capture.contains("Migration cancelled by user"),
            "a pause must not be logged as a cancel; got:\n{}",
            capture.dump()
        );

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// #3498's second log site: a pause that lands AFTER the last
    /// per-artifact check is only caught by `finalize_job_status`'s guard
    /// (`rows_affected == 0`), which also covers a deleted job row. The exit
    /// must name the observed status rather than guessing "paused or
    /// cancelled". Pre-fix this logged the ambiguous line; the specific
    /// assertion fails on the parent commit.
    #[tokio::test]
    async fn test_finalize_guard_skip_names_the_observed_status_3498() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let capture = LogCapture::default();
        let _guard = capture.install();

        let (job_id, conn_id, status, finished) = run_single_repo_job(
            &pool,
            "drain-pause-src",
            MockInterrupt::JobStatusOnDrain("paused"),
        )
        .await;

        assert_eq!(status, "paused", "the guard must leave the pause in place");
        assert!(!finished, "a paused job must not be stamped finished");
        assert!(
            capture.contains("Migration stopped before finalization"),
            "the finalize-guard exit must log with the observed status; got:\n{}",
            capture.dump()
        );
        assert!(
            capture.contains("status=paused"),
            "the log line must carry the status the worker re-read; got:\n{}",
            capture.dump()
        );

        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// The load-bearing shape change under the deleted-row log lines:
    /// `job_status` reads with `fetch_optional`, so a missing row is `None`
    /// rather than the `RowNotFound` error `is_paused`'s `fetch_one` raises.
    #[tokio::test]
    async fn test_job_status_returns_none_for_a_missing_row_3498() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let staging = tempfile::tempdir().expect("tempdir");
        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let worker = MigrationWorker::new(
            pool.clone(),
            registry,
            WorkerConfig {
                staging_path: staging.path().to_str().unwrap().to_string(),
                ..WorkerConfig::default()
            },
            CancellationToken::new(),
        );

        let status = worker
            .job_status(Uuid::new_v4())
            .await
            .expect("a missing row is not an error");
        assert_eq!(status, None, "a deleted/missing job row must read as None");
    }

    /// #3498's PREMISE, pinned against the real production cancel path.
    ///
    /// Every other test here reaches the interruption exit through
    /// `InterruptingSource`, whose mock writes the job status by hand. That
    /// leaves one link unproven: that a genuine operator cancel really does
    /// arrive at the worker as the status `cancelled`, and really does not
    /// arrive as a fired token. This test closes it by driving
    /// `POST /api/v1/migrations/{id}/cancel` through the actual router and
    /// the actual handler, then asking the worker's own observation
    /// primitives what they can see.
    ///
    /// It is the test that makes the fix's central claim checkable rather
    /// than merely argued: the cause `halt_on_interrupt` logs must be one the
    /// worker can observe. If someone later makes the in-process token real
    /// (a registry of running workers, per the issue's second option), the
    /// token assertion here fails and points at this exit.
    /// #5191: at the disk block threshold a running import pauses (resumable,
    /// with a summary naming the cause) instead of filling the volume.
    #[tokio::test]
    async fn test_a_blocked_disk_pauses_the_running_job_5191() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "disk-5191").await;
        sqlx::query("UPDATE migration_jobs SET status='running', started_at=NOW() WHERE id=$1")
            .bind(job_id)
            .execute(&pool)
            .await
            .expect("running");
        let staging = tempfile::tempdir().expect("tempdir");
        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let worker = MigrationWorker::new(
            pool.clone(),
            registry,
            WorkerConfig {
                staging_path: staging.path().to_str().unwrap().to_string(),
                ..WorkerConfig::default()
            },
            CancellationToken::new(),
        );

        crate::services::quota::disk::block_for_tests(false);
        assert!(
            !worker.is_paused(job_id).await.unwrap(),
            "not blocked: runs on"
        );
        crate::services::quota::disk::block_for_tests(true);
        assert!(
            worker.is_paused(job_id).await.unwrap(),
            "blocked: the job stops"
        );
        crate::services::quota::disk::block_for_tests(false);
        assert_eq!(
            worker.job_status(job_id).await.unwrap().as_deref(),
            Some("paused")
        );
        assert_eq!(
            read_error_summary(&pool, job_id).await.as_deref(),
            Some(DISK_PAUSE_SUMMARY)
        );
        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    #[tokio::test]
    async fn test_the_real_api_cancel_is_what_the_worker_observes_3498() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "probe-api-cancel").await;
        let (user_id, username) = tdh::create_user(&pool).await;
        sqlx::query("UPDATE migration_jobs SET status='running', started_at=NOW(), created_by=$1 WHERE id=$2")
            .bind(user_id)
            .bind(job_id)
            .execute(&pool)
            .await
            .expect("put the job in the running state a worker would be in");

        let staging = tempfile::tempdir().expect("tempdir");
        let state = tdh::build_state(pool.clone(), staging.path().to_str().unwrap());
        let auth = tdh::make_auth(user_id, &username);
        let app = tdh::router_with_auth_ext(crate::api::handlers::migration::router(), state, auth);
        let (code, body) = tdh::send(
            app,
            Request::builder()
                .method("POST")
                .uri(format!("/{job_id}/cancel"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            code,
            StatusCode::OK,
            "the real cancel handler must accept a running job: {}",
            String::from_utf8_lossy(&body)
        );

        // What the worker holds and what the worker can read.
        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let token = CancellationToken::new();
        let worker = MigrationWorker::new(
            pool.clone(),
            registry,
            WorkerConfig {
                staging_path: staging.path().to_str().unwrap().to_string(),
                ..WorkerConfig::default()
            },
            token.clone(),
        );

        assert!(
            !token.is_cancelled(),
            "PREMISE: a real API cancel never fires the worker's in-process token"
        );
        assert!(
            worker.is_paused(job_id).await.expect("is_paused"),
            "PREMISE: the real API cancel is what trips the worker's interrupt predicate"
        );
        assert_eq!(
            worker
                .job_status(job_id)
                .await
                .expect("job_status")
                .as_deref(),
            Some("cancelled"),
            "PREMISE: `cancelled` is the cause the worker can actually observe"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // #3590 / #3512: a finished job says what it really did (DB-gated)
    // -----------------------------------------------------------------------

    async fn read_error_summary(pool: &sqlx::PgPool, job_id: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT error_summary FROM migration_jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(pool)
            .await
            .expect("read error_summary")
    }

    /// A run that walked the repositories it was given and moved no per-item
    /// counter at all must not be indistinguishable from a successful one.
    ///
    /// This is the "false-positive clean completion" of #3590: the Nexus
    /// listing ran to its natural end without yielding anything, so the job
    /// finalized as `completed` with `completed_items: 0`, `failed_items: 0`
    /// and `transferred_bytes: 0` — a run that migrated nothing, reported
    /// through the API exactly like a run that migrated everything.
    /// `migration_jobs.status` has no value for it (migration 020's CHECK plus
    /// `completed_with_errors` from 207, which means something else), so the
    /// warning goes where the job endpoint already looks: `error_summary`.
    ///
    /// Fails-before: `error_summary` is NULL on a `completed` job that did
    /// nothing.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_completed_job_that_moved_no_counter_is_flagged_3590() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "noop-3590").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        seed_destination_repo(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;

        // The repository exists and is provisioned; its listing just answers
        // with nothing at all.
        run_enumerating_job(
            &pool,
            job_id,
            &repo_key,
            &[],
            WorkerConfig {
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        let finished = read_job_counters(&pool, job_id).await;
        assert_eq!(
            (
                finished.completed_items,
                finished.failed_items,
                finished.skipped_items
            ),
            (0, 0, 0),
            "PREMISE: this is the run whose counters never moved: {finished:?}"
        );
        assert_eq!(
            read_job_status(&pool, job_id).await,
            "completed",
            "PREMISE: the status alone still reads as a success"
        );

        let warning = read_error_summary(&pool, job_id)
            .await
            .expect("a run that migrated nothing must say so through the API");
        assert!(
            warning.contains("without processing a single artifact"),
            "the warning must name the no-op, not just be non-empty: {warning}"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// A run that really moved artifacts must NOT be flagged — the warning is
    /// only for the counters-never-moved case.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_successful_job_is_not_flagged_3590() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "real-3590").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        seed_destination_repo(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;

        run_enumerating_job(
            &pool,
            job_id,
            &repo_key,
            &[("one.tar.gz", 4), ("two.tar.gz", 8)],
            WorkerConfig {
                throttle_delay_ms: 0,
                ..WorkerConfig::default()
            },
        )
        .await;

        assert_eq!(
            read_error_summary(&pool, job_id).await,
            None,
            "a run that transferred artifacts must not be flagged as a no-op"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }

    /// The two halves of a migration report must be measured from the same
    /// place.
    ///
    /// The item counts come from `migration_items`, which is cumulative over
    /// every pass of a job; `total_bytes_transferred` came from
    /// `migration_jobs.transferred_bytes`, which the worker publishes per run
    /// — a resumed job re-lists from offset 0 and re-classifies the earlier
    /// pass's items as skipped, so the second run's byte counter only carries
    /// the artifacts *it* moved. A paused-and-resumed job therefore reported
    /// every artifact as migrated next to the byte total of the subset the
    /// last run moved (#3512).
    ///
    /// Every figure here is written by production code: pass one transfers two
    /// artifacts and is paused from inside a download, pass two transfers the
    /// rest. The fixture's only write between the passes is
    /// `status = 'running'`, which is what `resume_migration` does.
    ///
    /// Fails-before: `total_bytes_transferred` is 31 (the second run's two
    /// artifacts) against `artifacts.migrated: 4`.
    ///
    /// DB-gated via `try_pool` so it skips cleanly without `DATABASE_URL`.
    #[tokio::test]
    async fn test_report_bytes_are_cumulative_across_a_resumed_job_3512() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (repo_key, conn_id, job_id) = seed_single_repo_job(&pool, "report-3512").await;
        let tmp = tempfile::tempdir().expect("tempdir");
        seed_destination_repo(&pool, &repo_key, tmp.path()).await;
        approve_test_destination(&pool, job_id, &repo_key).await;

        let artifacts: [(&str, i64); 4] = [
            ("one.tar.gz", 4),
            ("two.tar.gz", 8),
            ("three.tar.gz", 15),
            ("four.tar.gz", 16),
        ];
        const ALL_BYTES: i64 = 4 + 8 + 15 + 16;
        let config = || WorkerConfig {
            throttle_delay_ms: 0,
            ..WorkerConfig::default()
        };

        // Pass one: two artifacts move, then the operator pauses.
        run_job_with_source(
            &pool,
            job_id,
            Arc::new(PausingSource::new(
                &pool,
                job_id,
                &repo_key,
                &artifacts,
                Some(2),
                false,
            )),
            config(),
        )
        .await;
        assert_eq!(read_job_status(&pool, job_id).await, "paused");

        // The operator resumes; pass two carries the job to completion.
        sqlx::query("UPDATE migration_jobs SET status = 'running' WHERE id = $1")
            .bind(job_id)
            .execute(&pool)
            .await
            .expect("resume the job");

        run_job_with_source(
            &pool,
            job_id,
            Arc::new(PausingSource::new(
                &pool, job_id, &repo_key, &artifacts, None, false,
            )),
            config(),
        )
        .await;

        let finished = read_job_counters(&pool, job_id).await;
        assert_eq!(
            read_job_status(&pool, job_id).await,
            "completed",
            "the resumed job must finish: {finished:?}"
        );
        assert!(
            finished.transferred_bytes < ALL_BYTES,
            "PREMISE: the job row's byte counter is per-run, so it is short of \
             the job's real total — that is the divergence being fixed: {finished:?}"
        );

        MigrationService::new(pool.clone())
            .generate_report(job_id)
            .await
            .expect("generate the migration report");

        let summary: serde_json::Value =
            sqlx::query_scalar("SELECT summary FROM migration_reports WHERE job_id = $1")
                .bind(job_id)
                .fetch_one(&pool)
                .await
                .expect("read the report summary");

        assert_eq!(
            summary["artifacts"]["migrated"].as_i64(),
            Some(artifacts.len() as i64),
            "PREMISE: the item half of the report is cumulative: {summary}"
        );
        assert_eq!(
            summary["total_bytes_transferred"].as_i64(),
            Some(ALL_BYTES),
            "the byte half must be cumulative too: a resumed job's report must \
             account for the bytes every pass moved, not only the last one's: \
             {summary}"
        );

        // Both halves now come from `migration_items`, so they cannot drift.
        let item_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT FROM migration_items \
             WHERE job_id = $1 AND status = 'completed'",
        )
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .expect("sum completed item sizes");
        assert_eq!(
            summary["total_bytes_transferred"].as_i64(),
            Some(item_bytes),
            "the report's bytes must be the sum of the items it counted"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE key = $1")
            .bind(&repo_key)
            .execute(&pool)
            .await;
        cleanup_single_repo_job(&pool, job_id, conn_id).await;
    }
}
