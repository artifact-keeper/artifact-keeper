//! OpenSearch integration service for full-text search indexing.
//!
//! Replaces the previous Meilisearch integration with OpenSearch 2.x,
//! providing the same public API surface (document types, search results,
//! reindex helpers) while taking advantage of OpenSearch features like
//! custom analyzers, multi-field mappings, and the `_bulk` API.

use chrono::{DateTime, Utc};
use opensearch::{
    auth::Credentials,
    cert::CertificateValidation,
    cluster::ClusterHealthParts,
    http::{
        request::JsonBody,
        transport::{SingleNodeConnectionPool, TransportBuilder},
    },
    indices::{IndicesCreateParts, IndicesExistsParts, IndicesRefreshParts},
    BulkParts, CountParts, DeleteParts, IndexParts, OpenSearch, SearchParts,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashMap;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::services::cluster_work::{try_acquire_scheduler_lease, SchedulerLease, WorkerIdentity};
use std::sync::atomic::{AtomicBool, Ordering};

/// The one cluster-wide lease every full reindex runs under, the startup
/// reindex and both admin endpoints alike, so they never overlap (#3502,
/// #6404). Overlapping runs raced each other's refresh-interval changes and
/// multiplied the load. The name predates the endpoints sharing it
const REINDEX_LEASE: &str = "opensearch_bootstrap_reindex";

/// Bounds a crashed holder, the renewal keeps a live reindex from becoming
/// reclaimable mid-stream
const REINDEX_LEASE_TTL_SECS: f64 = 6.0 * 3600.0;

/// Set while this process holds the reindex lease. The scheduler lease is
/// re-entrant for its owner, so without it two calls on one replica would both
/// get the lease
static REINDEX_IN_PROCESS: AtomicBool = AtomicBool::new(false);

/// The reindex lease and this process's claim on it, both end on drop
pub struct ReindexLease {
    lease: Option<SchedulerLease>,
    db: PgPool,
}

impl ReindexLease {
    /// Give the lease back so the next reindex need not wait out its TTL
    pub async fn release(mut self, db: &PgPool) {
        if let Some(lease) = self.lease.take() {
            lease.release(db).await;
        }
    }
}

impl Drop for ReindexLease {
    fn drop(&mut self) {
        // A reindex whose future was dropped (an admin request the caller or a
        // proxy gave up on) never reached `release`: give the lease back here,
        // or every replica answers 409 until its TTL
        if let Some(lease) = self.lease.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let db = self.db.clone();
                handle.spawn(async move { lease.release(&db).await });
            }
        }
        REINDEX_IN_PROCESS.store(false, Ordering::Release);
    }
}

/// The reindex lease, `Ok(None)` while another replica or call holds it, an
/// error when the lease table cannot be read
pub async fn acquire_reindex_lease(db: &PgPool) -> Result<Option<ReindexLease>> {
    if REINDEX_IN_PROCESS.swap(true, Ordering::AcqRel) {
        return Ok(None);
    }
    let mut claim = ReindexLease {
        lease: None,
        db: db.clone(),
    };
    claim.lease = try_acquire_scheduler_lease(
        db,
        REINDEX_LEASE,
        WorkerIdentity::for_process().as_str(),
        REINDEX_LEASE_TTL_SECS,
    )
    .await?;
    let held = claim.lease.is_some();
    Ok(held.then_some(claim))
}

/// [`acquire_reindex_lease`] for the startup reindex, which skips on an error
pub async fn try_acquire_reindex_lease(db: &PgPool) -> Option<ReindexLease> {
    acquire_reindex_lease(db).await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "reindex lease acquire failed; skipping");
        None
    })
}
use crate::models::access_scope::AccessScope;

/// Base name of the artifacts index, before any configured prefix is applied.
/// The effective name lives on [`OpenSearchService::artifacts_index`].
const ARTIFACTS_INDEX: &str = "artifacts";
/// Base name of the repositories index, before any configured prefix is
/// applied. See [`OpenSearchService::repositories_index`].
const REPOSITORIES_INDEX: &str = "repositories";
const BATCH_SIZE: usize = 1000;

// ---------------------------------------------------------------------------
// Document types
// ---------------------------------------------------------------------------

/// Document representing an artifact in the search index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactDocument {
    pub id: String,
    pub name: String,
    pub path: String,
    pub version: Option<String>,
    pub format: String,
    pub repository_id: String,
    pub repository_key: String,
    pub repository_name: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub download_count: i64,
    pub is_public: bool,
    pub created_at: i64,
}

/// Document representing a repository in the search index.
/// NOTE on `is_public` in the indexed documents and mappings below.
///
/// This field is DERIVED and means exactly "anonymously readable"
/// (`visibility == public`), not "not private". It is deliberately NOT widened
/// to carry the three-state `visibility` axis: doing so would change the index
/// mapping and force a full reindex on upgrade -- the most expensive and most
/// failure-prone step available -- for no behavioural gain, because the
/// authenticated path never consults this field. An authenticated caller's
/// repository set is computed in PostgreSQL by
/// `RepositoryService::build_visibility_clause_for` and reaches the query as
/// `accessible_repo_ids`, which already accounts for `internal`.
///
/// The cost of that choice, recorded rather than hidden: the index holds a
/// derived field whose name no longer matches the source of truth. Read it as
/// "anonymously readable" wherever it appears here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepositoryDocument {
    pub id: String,
    pub name: String,
    pub key: String,
    pub description: Option<String>,
    pub format: String,
    pub repo_type: String,
    pub is_public: bool,
    pub created_at: i64,
}

/// Search results wrapper.
#[derive(Debug, Clone, Serialize)]
pub struct SearchResults<T> {
    pub hits: Vec<T>,
    pub total_hits: usize,
    pub processing_time_ms: usize,
    pub query: String,
}

// ---------------------------------------------------------------------------
// OpenSearch service
// ---------------------------------------------------------------------------

/// Characters OpenSearch forbids anywhere in an index name.
const FORBIDDEN_INDEX_CHARS: [char; 9] = ['\\', '/', '*', '?', '"', '<', '>', '|', ','];

/// Validate a configured index-name prefix.
///
/// OpenSearch index names must be lowercase, must not contain whitespace or
/// any of [`FORBIDDEN_INDEX_CHARS`] (plus `#`), and must not begin with `-`,
/// `_` or `+`. Because the prefix is prepended to a fixed base name, the
/// leading-character rule applies to the prefix and every other rule applies
/// character-wise; validating here turns a deployment typo into a clear
/// startup error rather than an opaque rejection on the first index write.
///
/// An empty prefix is valid and preserves the historical unprefixed names.
pub(crate) fn validate_index_prefix(prefix: &str) -> Result<()> {
    if prefix.is_empty() {
        return Ok(());
    }

    if prefix.chars().any(|c| c.is_whitespace()) {
        return Err(AppError::Config(format!(
            "OpenSearch index prefix '{}' must not contain whitespace",
            prefix
        )));
    }

    if prefix.chars().any(|c| c.is_uppercase()) {
        return Err(AppError::Config(format!(
            "OpenSearch index prefix '{}' must be lowercase",
            prefix
        )));
    }

    if let Some(bad) = prefix
        .chars()
        .find(|c| FORBIDDEN_INDEX_CHARS.contains(c) || *c == '#')
    {
        return Err(AppError::Config(format!(
            "OpenSearch index prefix '{}' must not contain '{}'",
            prefix, bad
        )));
    }

    if prefix.starts_with('-') || prefix.starts_with('_') || prefix.starts_with('+') {
        return Err(AppError::Config(format!(
            "OpenSearch index prefix '{}' must not start with '-', '_' or '+'",
            prefix
        )));
    }

    Ok(())
}

/// Translate a caller's [`AccessScope`] into an OpenSearch `filter` clause
/// restricting results to repositories that caller may read.
///
/// Returns `None` for [`AccessScope::Admin`] — no restriction — and
/// `Some(terms-clause)` for an allowlist. `repository_id` is mapped as
/// `keyword`, so a `terms` clause matches it exactly.
///
/// Note this filters on `repository_id` and **never** on the indexed
/// `is_public` flag. `ArtifactDocument` denormalises repository visibility at
/// index time, and `RepositoryService::update` reindexes only the repository
/// document — not the artifact documents belonging to it — so a repository
/// flipped from public to private leaves its artifact documents carrying
/// `is_public: true` until the next full reindex. The caller's scope is
/// resolved from PostgreSQL per request and is the only authoritative source.
pub(crate) fn visibility_filter_clause(scope: &AccessScope) -> Option<Value> {
    match scope {
        AccessScope::Admin => None,
        AccessScope::Restricted(ids) => Some(json!({
            "terms": {
                "repository_id": ids.iter().map(|id| id.to_string()).collect::<Vec<_>>()
            }
        })),
    }
}

/// OpenSearch service for indexing and searching artifacts and repositories.
pub struct OpenSearchService {
    client: OpenSearch,
    /// Effective artifacts index name: the configured prefix followed by
    /// [`ARTIFACTS_INDEX`]. Resolved once at construction so every operation
    /// targets the same index.
    artifacts_index: String,
    /// Effective repositories index name: the configured prefix followed by
    /// [`REPOSITORIES_INDEX`].
    repositories_index: String,
}

impl std::fmt::Debug for OpenSearchService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenSearchService")
            .field("client", &"<OpenSearch>")
            .field("artifacts_index", &self.artifacts_index)
            .field("repositories_index", &self.repositories_index)
            .finish()
    }
}

impl OpenSearchService {
    /// Create a new OpenSearchService with unprefixed index names.
    ///
    /// Equivalent to [`Self::new_with_prefix`] with an empty prefix, i.e. the
    /// indexes are exactly `artifacts` and `repositories`.
    pub fn new(
        url: &str,
        username: Option<&str>,
        password: Option<&str>,
        allow_invalid_certs: bool,
    ) -> Result<Self> {
        Self::new_with_prefix(url, username, password, allow_invalid_certs, "")
    }

    /// Create a new OpenSearchService connected to the given OpenSearch cluster,
    /// namespacing both indexes with `prefix`.
    ///
    /// When `username` and `password` are provided the client authenticates
    /// with HTTP basic auth. Set `allow_invalid_certs` to `true` when running
    /// against a development cluster with self-signed certificates.
    ///
    /// `prefix` is prepended verbatim to both base index names, so `ak-prod-`
    /// yields `ak-prod-artifacts` and `ak-prod-repositories`. An empty prefix
    /// preserves the historical unprefixed names. The prefix is validated here
    /// rather than at first use, so a typo surfaces as a startup configuration
    /// error instead of an opaque OpenSearch rejection on the first write.
    pub fn new_with_prefix(
        url: &str,
        username: Option<&str>,
        password: Option<&str>,
        allow_invalid_certs: bool,
        prefix: &str,
    ) -> Result<Self> {
        validate_index_prefix(prefix)?;
        let parsed = Url::parse(url)
            .map_err(|e| AppError::Config(format!("Invalid OpenSearch URL '{}': {}", url, e)))?;

        let conn_pool = SingleNodeConnectionPool::new(parsed);
        let mut builder = TransportBuilder::new(conn_pool);

        if let (Some(u), Some(p)) = (username, password) {
            builder = builder.auth(Credentials::Basic(u.to_string(), p.to_string()));
        }

        if allow_invalid_certs {
            builder = builder.cert_validation(CertificateValidation::None);
        }

        let transport = builder.build().map_err(|e| {
            AppError::Config(format!("Failed to build OpenSearch transport: {}", e))
        })?;

        Ok(Self {
            client: OpenSearch::new(transport),
            artifacts_index: format!("{}{}", prefix, ARTIFACTS_INDEX),
            repositories_index: format!("{}{}", prefix, REPOSITORIES_INDEX),
        })
    }

    /// The effective artifacts index name (configured prefix + base name).
    pub fn artifacts_index(&self) -> &str {
        &self.artifacts_index
    }

    /// The effective repositories index name (configured prefix + base name).
    pub fn repositories_index(&self) -> &str {
        &self.repositories_index
    }

    /// Configure indexes with explicit mappings and custom analyzers.
    ///
    /// Creates the `artifacts` and `repositories` indexes if they do not
    /// already exist. Each index uses:
    /// - `path_hierarchy` tokenizer for hierarchical path fields
    /// - `edge_ngram` filter on the `name` field for prefix / typeahead queries
    /// - text + keyword multi-fields so the same field can be searched and filtered
    pub async fn configure_indexes(&self) -> Result<()> {
        self.ensure_index(&self.artifacts_index, Self::artifacts_index_body())
            .await?;
        self.ensure_index(&self.repositories_index, Self::repositories_index_body())
            .await?;

        tracing::info!("OpenSearch indexes configured successfully");
        Ok(())
    }

    /// Index a single artifact document.
    pub async fn index_artifact(&self, doc: &ArtifactDocument) -> Result<()> {
        let body = serde_json::to_value(doc)
            .map_err(|e| AppError::Internal(format!("Failed to serialize artifact doc: {}", e)))?;

        let response = self
            .client
            .index(IndexParts::IndexId(&self.artifacts_index, &doc.id))
            .body(body)
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("Failed to index artifact: {}", e)))?;

        let status = response.status_code();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!(
                "Failed to index artifact (HTTP {}): {}",
                status, text
            )));
        }
        Ok(())
    }

    /// Index a single repository document.
    pub async fn index_repository(&self, doc: &RepositoryDocument) -> Result<()> {
        let body = serde_json::to_value(doc).map_err(|e| {
            AppError::Internal(format!("Failed to serialize repository doc: {}", e))
        })?;

        let response = self
            .client
            .index(IndexParts::IndexId(&self.repositories_index, &doc.id))
            .body(body)
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("Failed to index repository: {}", e)))?;

        let status = response.status_code();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!(
                "Failed to index repository (HTTP {}): {}",
                status, text
            )));
        }
        Ok(())
    }

    /// Remove an artifact from the search index.
    ///
    /// A 404 response is treated as success (the document was already gone).
    pub async fn remove_artifact(&self, artifact_id: &str) -> Result<()> {
        let response = self
            .client
            .delete(DeleteParts::IndexId(&self.artifacts_index, artifact_id))
            .send()
            .await
            .map_err(|e| {
                AppError::Internal(format!("Failed to remove artifact from index: {}", e))
            })?;

        let status = response.status_code().as_u16();
        if status != 200 && status != 404 {
            let text = response.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!(
                "Failed to remove artifact from index (HTTP {}): {}",
                status, text
            )));
        }
        Ok(())
    }

    /// Remove many artifacts from the search index, one `_bulk` request per
    /// [`BATCH_SIZE`] ids (#6469): a lifecycle sweep removes every document
    /// it soft-deleted this way instead of one DELETE per artifact.
    ///
    /// An id that has no document is `not_found` in the bulk reply, which is
    /// success, as in [`Self::remove_artifact`]. Any other per-item failure
    /// fails the call after every chunk has been sent.
    pub async fn remove_artifacts(&self, artifact_ids: &[Uuid]) -> Result<()> {
        let mut failed = 0usize;
        for chunk in artifact_ids.chunks(BATCH_SIZE) {
            let body: Vec<JsonBody<Value>> = chunk
                .iter()
                .map(|id| {
                    json!({ "delete": { "_index": self.artifacts_index, "_id": id.to_string() } })
                        .into()
                })
                .collect();
            let response = self
                .client
                .bulk(BulkParts::Index(&self.artifacts_index))
                .body(body)
                .send()
                .await
                .map_err(|e| AppError::Internal(format!("Bulk delete request failed: {}", e)))?;
            let status = response.status_code();
            if !status.is_success() {
                let text = response.text().await.unwrap_or_default();
                return Err(AppError::Internal(format!(
                    "Bulk delete failed (HTTP {}): {}",
                    status, text
                )));
            }
            let reply: Value = response.json().await.unwrap_or(Value::Null);
            failed += bulk_delete_failures(&reply);
        }
        if failed > 0 {
            return Err(AppError::Internal(format!(
                "Bulk delete had {} failed items out of {}",
                failed,
                artifact_ids.len()
            )));
        }
        Ok(())
    }

    /// Remove a repository from the search index.
    ///
    /// A 404 response is treated as success (the document was already gone).
    pub async fn remove_repository(&self, repo_id: &str) -> Result<()> {
        let response = self
            .client
            .delete(DeleteParts::IndexId(&self.repositories_index, repo_id))
            .send()
            .await
            .map_err(|e| {
                AppError::Internal(format!("Failed to remove repository from index: {}", e))
            })?;

        let status = response.status_code().as_u16();
        if status != 200 && status != 404 {
            let text = response.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!(
                "Failed to remove repository from index (HTTP {}): {}",
                status, text
            )));
        }
        Ok(())
    }

    /// Search artifacts by query string with optional filters and sorting.
    ///
    /// The `filter` parameter accepts Meilisearch-style filter expressions
    /// (e.g. `format = maven AND repository_key = libs-release`) which are
    /// translated into OpenSearch bool/filter clauses via [`translate_filter`].
    ///
    /// The `sort` parameter accepts Meilisearch-style sort strings
    /// (e.g. `["created_at:desc", "name:asc"]`) which are translated into
    /// OpenSearch sort clauses via [`translate_sort`].
    /// Search the artifacts index, restricted to what `scope` permits.
    ///
    /// `scope` is authoritative and comes from PostgreSQL for the current
    /// request; the indexed `is_public` flag is never consulted, because it can
    /// be stale (see [`visibility_filter_clause`]). An
    /// [`AccessScope::Restricted`] allowlist that is **empty** returns no
    /// results without querying the cluster at all — deny-by-default, and it
    /// avoids depending on how OpenSearch treats an empty `terms` array.
    pub async fn search_artifacts(
        &self,
        query: &str,
        filter: Option<&str>,
        sort: Option<&[&str]>,
        limit: usize,
        offset: usize,
        scope: &AccessScope,
    ) -> Result<SearchResults<ArtifactDocument>> {
        if matches!(scope, AccessScope::Restricted(ids) if ids.is_empty()) {
            return Ok(SearchResults {
                hits: Vec::new(),
                total_hits: 0,
                processing_time_ms: 0,
                query: query.to_string(),
            });
        }

        let mut must_clause = json!({
            "multi_match": {
                "query": query,
                "fields": ["name^3", "path^2", "version", "repository_key", "repository_name", "content_type"],
                "type": "best_fields",
                "fuzziness": "AUTO"
            }
        });

        // For empty queries, match everything
        if query.is_empty() {
            must_clause = json!({ "match_all": {} });
        }

        let mut filter_clauses = filter.map(translate_filter).unwrap_or_default();
        if let Some(visibility) = visibility_filter_clause(scope) {
            filter_clauses.push(visibility);
        }

        let mut body = json!({
            "query": {
                "bool": {
                    "must": [must_clause],
                    "filter": filter_clauses
                }
            },
            "from": offset,
            "size": limit,
            "track_total_hits": true
        });

        if let Some(sort_specs) = sort {
            let os_sort = translate_sort(sort_specs);
            if !os_sort.is_empty() {
                body["sort"] = Value::Array(os_sort);
            }
        }

        let response = self
            .client
            .search(SearchParts::Index(&[self.artifacts_index.as_str()]))
            .body(body)
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("Artifact search failed: {}", e)))?;

        let status = response.status_code();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!(
                "Artifact search failed (HTTP {}): {}",
                status, text
            )));
        }

        let body: Value = response.json().await.map_err(|e| {
            AppError::Internal(format!("Failed to parse artifact search response: {}", e))
        })?;

        parse_search_response(query, &body)
    }

    /// Search repositories by query string with optional filters.
    pub async fn search_repositories(
        &self,
        query: &str,
        filter: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<SearchResults<RepositoryDocument>> {
        let mut must_clause = json!({
            "multi_match": {
                "query": query,
                "fields": ["name^3", "key^2", "description", "format"],
                "type": "best_fields",
                "fuzziness": "AUTO"
            }
        });

        if query.is_empty() {
            must_clause = json!({ "match_all": {} });
        }

        let filter_clauses = filter.map(translate_filter).unwrap_or_default();

        let body = json!({
            "query": {
                "bool": {
                    "must": [must_clause],
                    "filter": filter_clauses
                }
            },
            "from": offset,
            "size": limit,
            "track_total_hits": true
        });

        let response = self
            .client
            .search(SearchParts::Index(&[self.repositories_index.as_str()]))
            .body(body)
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("Repository search failed: {}", e)))?;

        let status = response.status_code();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!(
                "Repository search failed (HTTP {}): {}",
                status, text
            )));
        }

        let body: Value = response.json().await.map_err(|e| {
            AppError::Internal(format!("Failed to parse repository search response: {}", e))
        })?;

        parse_search_response(query, &body)
    }

    /// Check if the artifacts index is empty (used to trigger initial reindex).
    ///
    /// An `index_not_found_exception` is treated as empty (the index has not
    /// been populated yet).
    pub async fn is_index_empty(&self) -> Result<bool> {
        let response = self
            .client
            .count(CountParts::Index(&[self.artifacts_index.as_str()]))
            .send()
            .await;

        match response {
            Ok(resp) => {
                let status = resp.status_code().as_u16();
                if status == 404 {
                    return Ok(true);
                }
                if !resp.status_code().is_success() {
                    let text = resp.text().await.unwrap_or_default();
                    return Err(AppError::Internal(format!(
                        "Failed to get index count (HTTP {}): {}",
                        status, text
                    )));
                }
                let body: Value = resp.json().await.map_err(|e| {
                    AppError::Internal(format!("Failed to parse count response: {}", e))
                })?;
                let count = body["count"].as_u64().unwrap_or(0);
                Ok(count == 0)
            }
            Err(e) => Err(AppError::Internal(format!(
                "Failed to get index stats: {}",
                e
            ))),
        }
    }

    /// Reindex all artifacts from the database into OpenSearch.
    ///
    /// Uses cursor-based pagination to avoid loading all rows into memory.
    /// Artifacts inserted concurrently during a reindex may be skipped;
    /// they are indexed individually via [`index_artifact`] on creation.
    ///
    /// Refresh is disabled for the duration of the bulk import and forced
    /// once at the end, which significantly improves indexing throughput.
    ///
    /// `abort` is the bootstrap-reindex scheduler-lease loss token (#3502);
    /// see [`Self::full_reindex`]. Manual admin reindexes pass `None`.
    pub async fn full_reindex_artifacts(
        &self,
        db: &PgPool,
        abort: Option<&CancellationToken>,
    ) -> Result<usize> {
        tracing::info!("Starting full artifact reindex");

        self.set_refresh_interval(&self.artifacts_index, "-1")
            .await?;

        let page_size: i64 = BATCH_SIZE as i64;
        let mut last_id: Option<Uuid> = None;
        let mut total = 0usize;

        loop {
            // Lease lost mid-reindex (#3502): another replica may already be
            // running its own full reindex. Stop issuing bulk writes, restore
            // the refresh interval, and surface the abort to the caller.
            if abort.is_some_and(|lost| lost.is_cancelled()) {
                self.set_refresh_interval(ARTIFACTS_INDEX, "1s").await?;
                return Err(AppError::Internal(format!(
                    "full artifact reindex aborted after {} documents: \
                     singleton lease lost (another replica may own the job)",
                    total
                )));
            }

            let rows = sqlx::query_as::<_, ArtifactRow>(
                r#"
                SELECT
                    a.id,
                    a.name,
                    a.path,
                    a.version,
                    a.content_type,
                    a.size_bytes,
                    a.created_at,
                    r.id AS repository_id,
                    r.key AS repository_key,
                    r.name AS repository_name,
                    r.format::text AS format,
                    r.is_public
                FROM artifacts a
                INNER JOIN repositories r ON a.repository_id = r.id
                WHERE a.is_deleted = false
                  AND ($1::uuid IS NULL OR a.id > $1)
                ORDER BY a.id
                LIMIT $2
                "#,
            )
            .bind(last_id)
            .bind(page_size)
            .fetch_all(db)
            .await
            .map_err(|e| {
                AppError::Database(format!(
                    "Failed to fetch artifacts for reindex (after {} documents): {}",
                    total, e
                ))
            })?;

            if rows.is_empty() {
                break;
            }

            let artifact_ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
            let download_counts: HashMap<Uuid, i64> =
                sqlx::query_as::<_, ArtifactDownloadCountRow>(
                    r#"
                SELECT artifact_id, COUNT(*)::BIGINT AS download_count
                FROM download_statistics
                WHERE artifact_id = ANY($1)
                GROUP BY artifact_id
                "#,
                )
                .bind(&artifact_ids)
                .fetch_all(db)
                .await
                .map_err(|e| {
                    AppError::Database(format!(
                        "Failed to fetch artifact download counts for reindex (after {} documents): {}",
                        total, e
                    ))
                })?
                .into_iter()
                .map(|row| (row.artifact_id, row.download_count))
                .collect();

            last_id = rows.last().map(|row| row.id);
            let documents = build_artifact_batch(rows, &download_counts);
            let batch_len = documents.len();

            self.bulk_index(&self.artifacts_index, &documents)
                .await
                .map_err(|e| {
                    AppError::Internal(format!(
                        "Failed to batch index artifacts (after {} documents, batch of {}): {}",
                        total, batch_len, e
                    ))
                })?;
            total += batch_len;

            tracing::info!(
                batch = documents.len(),
                total_so_far = total,
                "Indexed artifact batch"
            );
        }

        self.set_refresh_interval(&self.artifacts_index, "1s")
            .await?;
        self.force_refresh(&self.artifacts_index).await?;

        tracing::info!("Artifact reindex complete: {} documents indexed", total);
        Ok(total)
    }

    /// Reindex all repositories from the database into OpenSearch.
    ///
    /// Uses cursor-based pagination to avoid loading all rows into memory.
    /// Repositories inserted concurrently during a reindex may be skipped;
    /// they are indexed individually via [`index_repository`] on creation.
    ///
    /// `abort` is the bootstrap-reindex scheduler-lease loss token (#3502);
    /// see [`Self::full_reindex`]. Manual admin reindexes pass `None`.
    pub async fn full_reindex_repositories(
        &self,
        db: &PgPool,
        abort: Option<&CancellationToken>,
    ) -> Result<usize> {
        tracing::info!("Starting full repository reindex");

        self.set_refresh_interval(&self.repositories_index, "-1")
            .await?;

        let page_size: i64 = BATCH_SIZE as i64;
        let mut last_id: Option<Uuid> = None;
        let mut total = 0usize;

        loop {
            // Lease lost mid-reindex (#3502): stop issuing bulk writes,
            // restore the refresh interval, and surface the abort.
            if abort.is_some_and(|lost| lost.is_cancelled()) {
                self.set_refresh_interval(REPOSITORIES_INDEX, "1s").await?;
                return Err(AppError::Internal(format!(
                    "full repository reindex aborted after {} documents: \
                     singleton lease lost (another replica may own the job)",
                    total
                )));
            }

            let rows = sqlx::query_as::<_, RepositoryRow>(
                r#"
                SELECT
                    id,
                    name,
                    key,
                    description,
                    format::text AS format,
                    repo_type::text AS repo_type,
                    is_public,
                    created_at
                FROM repositories
                WHERE ($1::uuid IS NULL OR id > $1)
                ORDER BY id
                LIMIT $2
                "#,
            )
            .bind(last_id)
            .bind(page_size)
            .fetch_all(db)
            .await
            .map_err(|e| {
                AppError::Database(format!(
                    "Failed to fetch repositories for reindex (after {} documents): {}",
                    total, e
                ))
            })?;

            if rows.is_empty() {
                break;
            }

            last_id = rows.last().map(|row| row.id);
            let documents = build_repository_batch(rows);
            let batch_len = documents.len();

            self.bulk_index(&self.repositories_index, &documents)
                .await
                .map_err(|e| {
                    AppError::Internal(format!(
                        "Failed to batch index repositories (after {} documents, batch of {}): {}",
                        total, batch_len, e
                    ))
                })?;
            total += batch_len;

            tracing::info!(
                batch = documents.len(),
                total_so_far = total,
                "Indexed repository batch"
            );
        }

        self.set_refresh_interval(&self.repositories_index, "1s")
            .await?;
        self.force_refresh(&self.repositories_index).await?;

        tracing::info!("Repository reindex complete: {} documents indexed", total);
        Ok(total)
    }

    /// [`Self::full_reindex`] under the reindex lease, stopped between batches
    /// if another replica reclaims it, released at the end
    pub async fn full_reindex_leased(
        &self,
        db: &PgPool,
        lease: ReindexLease,
    ) -> Result<(usize, usize)> {
        let (renewal, lost) = lease
            .lease
            .as_ref()
            .expect("an acquired reindex lease")
            .spawn_renewal_with_cancellation(db.clone(), REINDEX_LEASE_TTL_SECS);
        let result = self.full_reindex(db, Some(&lost)).await;
        drop(renewal);
        lease.release(db).await;
        result
    }

    /// Run a full reindex of both artifacts and repositories.
    ///
    /// Returns the count of (artifacts, repositories) indexed.
    ///
    /// `abort` is the `opensearch_bootstrap_reindex` scheduler-lease loss
    /// token (#3502): the bootstrap caller heartbeats the singleton lease
    /// while the reindex runs, and the token fires when a renewal reports
    /// the lease lost — another replica may already be running its own full
    /// reindex. Both page loops observe it between batches and abort with an
    /// error instead of racing the new owner's bulk writes. The manual admin
    /// reindex endpoints pass `None`: they are operator-invoked and not
    /// lease-guarded.
    pub async fn full_reindex(
        &self,
        db: &PgPool,
        abort: Option<&CancellationToken>,
    ) -> Result<(usize, usize)> {
        let artifacts = self.full_reindex_artifacts(db, abort).await?;
        tracing::info!("Artifact reindex phase complete, proceeding to repositories");
        let repositories = self.full_reindex_repositories(db, abort).await?;
        tracing::info!("Full reindex complete");
        Ok((artifacts, repositories))
    }

    /// Return the cluster health status: `"green"`, `"yellow"`, or `"red"`.
    pub async fn cluster_health(&self) -> Result<String> {
        let response = self
            .client
            .cluster()
            .health(ClusterHealthParts::None)
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("Failed to get cluster health: {}", e)))?;

        let status = response.status_code();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!(
                "Cluster health check failed (HTTP {}): {}",
                status, text
            )));
        }

        let body: Value = response
            .json()
            .await
            .map_err(|e| AppError::Internal(format!("Failed to parse cluster health: {}", e)))?;

        let health = body["status"].as_str().unwrap_or("red").to_string();

        Ok(health)
    }

    // -----------------------------------------------------------------------
    // Private helpers
    // -----------------------------------------------------------------------

    /// Create an index if it does not already exist.
    async fn ensure_index(&self, name: &str, body: Value) -> Result<()> {
        let exists = self
            .client
            .indices()
            .exists(IndicesExistsParts::Index(&[name]))
            .send()
            .await
            .map_err(|e| {
                AppError::Internal(format!("Failed to check if index '{}' exists: {}", name, e))
            })?;

        if exists.status_code().is_success() {
            tracing::debug!("Index '{}' already exists, skipping creation", name);
            return Ok(());
        }

        let response = self
            .client
            .indices()
            .create(IndicesCreateParts::Index(name))
            .body(body)
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("Failed to create index '{}': {}", name, e)))?;

        let status = response.status_code();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!(
                "Failed to create index '{}' (HTTP {}): {}",
                name, status, text
            )));
        }

        tracing::info!("Created OpenSearch index '{}'", name);
        Ok(())
    }

    /// Bulk-index a slice of serializable documents into the given index.
    ///
    /// Each document must have an `id` field used as the `_id`. The method
    /// builds an NDJSON body (action + source pairs) and sends it to the
    /// `_bulk` endpoint.
    async fn bulk_index<T: Serialize + HasId>(&self, index: &str, docs: &[T]) -> Result<()> {
        if docs.is_empty() {
            return Ok(());
        }

        let mut ndjson_body: Vec<JsonBody<Value>> = Vec::with_capacity(docs.len() * 2);
        for doc in docs {
            ndjson_body.push(json!({ "index": { "_index": index, "_id": doc.doc_id() } }).into());
            let source = serde_json::to_value(doc).map_err(|e| {
                AppError::Internal(format!("Failed to serialize document for bulk: {}", e))
            })?;
            ndjson_body.push(source.into());
        }

        let response = self
            .client
            .bulk(BulkParts::Index(index))
            .body(ndjson_body)
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("Bulk index request failed: {}", e)))?;

        let status = response.status_code();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!(
                "Bulk index failed (HTTP {}): {}",
                status, text
            )));
        }

        // Check for per-item errors in the bulk response
        let body: Value = response
            .json()
            .await
            .map_err(|e| AppError::Internal(format!("Failed to parse bulk response: {}", e)))?;

        if body["errors"].as_bool() == Some(true) {
            // Count failing items for the error message rather than dumping
            // the entire response, which can be very large.
            let failed = body["items"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter(|item| item["index"]["status"].as_u64().is_none_or(|s| s >= 400))
                        .count()
                })
                .unwrap_or(0);
            return Err(AppError::Internal(format!(
                "Bulk index had {} failed items out of {}",
                failed,
                docs.len()
            )));
        }

        Ok(())
    }

    /// Change the refresh interval for an index.
    ///
    /// Set to `"-1"` to disable automatic refreshing during bulk ingestion,
    /// then restore to `"1s"` (the OpenSearch default) afterward.
    async fn set_refresh_interval(&self, index: &str, interval: &str) -> Result<()> {
        let body = json!({
            "index": {
                "refresh_interval": interval
            }
        });

        let response = self
            .client
            .indices()
            .put_settings(opensearch::indices::IndicesPutSettingsParts::Index(&[
                index,
            ]))
            .body(body)
            .send()
            .await
            .map_err(|e| {
                AppError::Internal(format!(
                    "Failed to set refresh_interval on '{}': {}",
                    index, e
                ))
            })?;

        if !response.status_code().is_success() {
            let text = response.text().await.unwrap_or_default();
            tracing::warn!(
                "Failed to set refresh_interval='{}' on index '{}': {}",
                interval,
                index,
                text
            );
        }

        Ok(())
    }

    /// Force a refresh of the index so all indexed documents become searchable.
    async fn force_refresh(&self, index: &str) -> Result<()> {
        let response = self
            .client
            .indices()
            .refresh(IndicesRefreshParts::Index(&[index]))
            .send()
            .await
            .map_err(|e| {
                AppError::Internal(format!("Failed to refresh index '{}': {}", index, e))
            })?;

        if !response.status_code().is_success() {
            let text = response.text().await.unwrap_or_default();
            tracing::warn!("Failed to refresh index '{}': {}", index, text);
        }

        Ok(())
    }

    /// Index body for the `artifacts` index.
    ///
    /// Custom analyzers:
    /// - `path_analyzer`: uses the `path_hierarchy` tokenizer so queries for
    ///   `com/example` match `com/example/lib/1.0/lib-1.0.jar`.
    /// - `name_ngram_analyzer`: uses an `edge_ngram` filter (min 2, max 20)
    ///   so typing `my-art` matches `my-artifact`.
    fn artifacts_index_body() -> Value {
        json!({
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,
                "analysis": {
                    "tokenizer": {
                        "path_tokenizer": {
                            "type": "path_hierarchy"
                        }
                    },
                    "filter": {
                        "edge_ngram_filter": {
                            "type": "edge_ngram",
                            "min_gram": 2,
                            "max_gram": 20
                        }
                    },
                    "analyzer": {
                        "path_analyzer": {
                            "tokenizer": "path_tokenizer"
                        },
                        "name_ngram_analyzer": {
                            "tokenizer": "standard",
                            "filter": ["lowercase", "edge_ngram_filter"]
                        }
                    }
                }
            },
            "mappings": {
                "properties": {
                    "id":              { "type": "keyword" },
                    "name": {
                        "type": "text",
                        "analyzer": "name_ngram_analyzer",
                        "search_analyzer": "standard",
                        "fields": {
                            "keyword": { "type": "keyword" }
                        }
                    },
                    "path": {
                        "type": "text",
                        "analyzer": "path_analyzer",
                        "fields": {
                            "keyword": { "type": "keyword" }
                        }
                    },
                    "version": {
                        "type": "text",
                        "fields": {
                            "keyword": { "type": "keyword" }
                        }
                    },
                    "format":          { "type": "keyword" },
                    "repository_id":   { "type": "keyword" },
                    "repository_key":  { "type": "keyword" },
                    "repository_name": {
                        "type": "text",
                        "fields": {
                            "keyword": { "type": "keyword" }
                        }
                    },
                    "content_type":    { "type": "keyword" },
                    "size_bytes":      { "type": "long" },
                    "download_count":  { "type": "long" },
                    "is_public":       { "type": "boolean" },
                    "created_at":      { "type": "long" }
                }
            }
        })
    }

    /// Index body for the `repositories` index.
    fn repositories_index_body() -> Value {
        json!({
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,
                "analysis": {
                    "filter": {
                        "edge_ngram_filter": {
                            "type": "edge_ngram",
                            "min_gram": 2,
                            "max_gram": 20
                        }
                    },
                    "analyzer": {
                        "name_ngram_analyzer": {
                            "tokenizer": "standard",
                            "filter": ["lowercase", "edge_ngram_filter"]
                        }
                    }
                }
            },
            "mappings": {
                "properties": {
                    "id":          { "type": "keyword" },
                    "name": {
                        "type": "text",
                        "analyzer": "name_ngram_analyzer",
                        "search_analyzer": "standard",
                        "fields": {
                            "keyword": { "type": "keyword" }
                        }
                    },
                    "key": {
                        "type": "text",
                        "fields": {
                            "keyword": { "type": "keyword" }
                        }
                    },
                    "description": { "type": "text" },
                    "format":      { "type": "keyword" },
                    "repo_type":   { "type": "keyword" },
                    "is_public":   { "type": "boolean" },
                    "created_at":  { "type": "long" }
                }
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Trait for extracting document IDs in bulk_index
// ---------------------------------------------------------------------------

trait HasId {
    fn doc_id(&self) -> &str;
}

impl HasId for ArtifactDocument {
    fn doc_id(&self) -> &str {
        &self.id
    }
}

impl HasId for RepositoryDocument {
    fn doc_id(&self) -> &str {
        &self.id
    }
}

// ---------------------------------------------------------------------------
// Internal row types for reindex queries
// ---------------------------------------------------------------------------

/// Internal row type for artifact reindex queries.
#[derive(Debug, sqlx::FromRow)]
struct ArtifactRow {
    id: Uuid,
    name: String,
    path: String,
    version: Option<String>,
    content_type: String,
    size_bytes: i64,
    created_at: DateTime<Utc>,
    repository_id: Uuid,
    repository_key: String,
    repository_name: String,
    format: String,
    is_public: bool,
}

/// Internal row type for repository reindex queries.
#[derive(Debug, sqlx::FromRow)]
struct RepositoryRow {
    id: Uuid,
    name: String,
    key: String,
    description: Option<String>,
    format: String,
    repo_type: String,
    is_public: bool,
    created_at: DateTime<Utc>,
}

/// Internal row type for per-artifact download count aggregation.
#[derive(Debug, sqlx::FromRow)]
struct ArtifactDownloadCountRow {
    artifact_id: Uuid,
    download_count: i64,
}

// ---------------------------------------------------------------------------
// Batch builders and row-to-document converters
// ---------------------------------------------------------------------------

/// Build a batch of [`ArtifactDocument`]s from database rows and per-artifact download counts.
///
/// Artifacts with no entry in `download_counts` default to 0,
/// matching the previous `COALESCE(ds.download_count, 0)` behavior.
/// Items of a `_bulk` delete reply that failed (#6469). `not_found` (404)
/// is not a failure: the document was already gone.
fn bulk_delete_failures(reply: &Value) -> usize {
    if reply["errors"].as_bool() != Some(true) {
        return 0;
    }
    reply["items"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter(|item| {
                    item["delete"]["status"]
                        .as_u64()
                        .is_none_or(|s| s >= 400 && s != 404)
                })
                .count()
        })
        .unwrap_or(0)
}

fn build_artifact_batch(
    rows: Vec<ArtifactRow>,
    download_counts: &HashMap<Uuid, i64>,
) -> Vec<ArtifactDocument> {
    rows.into_iter()
        .map(|row| {
            let dc = download_counts.get(&row.id).copied().unwrap_or_default();
            artifact_document_from_row(row, dc)
        })
        .collect()
}

/// Build a batch of [`RepositoryDocument`]s from database rows.
fn build_repository_batch(rows: Vec<RepositoryRow>) -> Vec<RepositoryDocument> {
    rows.into_iter().map(repository_document_from_row).collect()
}

fn artifact_document_from_row(row: ArtifactRow, download_count: i64) -> ArtifactDocument {
    ArtifactDocument {
        id: row.id.to_string(),
        name: row.name,
        path: row.path,
        version: row.version,
        format: row.format,
        repository_id: row.repository_id.to_string(),
        repository_key: row.repository_key,
        repository_name: row.repository_name,
        content_type: row.content_type,
        size_bytes: row.size_bytes,
        download_count,
        is_public: row.is_public,
        created_at: row.created_at.timestamp(),
    }
}

fn repository_document_from_row(row: RepositoryRow) -> RepositoryDocument {
    RepositoryDocument {
        id: row.id.to_string(),
        name: row.name,
        key: row.key,
        description: row.description,
        format: row.format,
        repo_type: row.repo_type,
        is_public: row.is_public,
        created_at: row.created_at.timestamp(),
    }
}

// ---------------------------------------------------------------------------
// Filter and sort translation
// ---------------------------------------------------------------------------

/// Translate a Meilisearch-style filter string into a vec of OpenSearch
/// bool filter clauses.
///
/// Supported operators: `=`, `!=`, `>`, `>=`, `<`, `<=`, `AND`.
/// Boolean values (`true`/`false`) and numeric values are handled.
///
/// Examples:
/// - `"format = maven"` -> `[{"term": {"format": "maven"}}]`
/// - `"format = maven AND repository_key = libs-release"` ->
///   `[{"term": {"format": "maven"}}, {"term": {"repository_key": "libs-release"}}]`
/// - `"size_bytes > 1024"` -> `[{"range": {"size_bytes": {"gt": 1024}}}]`
/// - `"is_public = true"` -> `[{"term": {"is_public": true}}]`
fn translate_filter(filter: &str) -> Vec<Value> {
    let mut clauses = Vec::new();

    // Split on AND (case-insensitive)
    let parts: Vec<&str> = filter.split(" AND ").collect();
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }

        if let Some(clause) = parse_single_filter(part) {
            clauses.push(clause);
        }
    }

    clauses
}

/// Parse a single filter expression like `field = value` or `field > 42`.
fn parse_single_filter(expr: &str) -> Option<Value> {
    // Order matters: check two-char operators before single-char
    let operators = ["!=", ">=", "<=", "=", ">", "<"];

    for op in &operators {
        if let Some(pos) = expr.find(op) {
            let field = expr[..pos].trim();
            let value_str = expr[pos + op.len()..].trim();

            if field.is_empty() || value_str.is_empty() {
                continue;
            }

            // Strip surrounding quotes from value
            let value_str = value_str.trim_matches('"').trim_matches('\'');

            return Some(match *op {
                "=" => {
                    let val = parse_filter_value(value_str);
                    json!({ "term": { field: val } })
                }
                "!=" => {
                    let val = parse_filter_value(value_str);
                    json!({ "bool": { "must_not": [{ "term": { field: val } }] } })
                }
                ">" => {
                    let val = parse_filter_value(value_str);
                    json!({ "range": { field: { "gt": val } } })
                }
                ">=" => {
                    let val = parse_filter_value(value_str);
                    json!({ "range": { field: { "gte": val } } })
                }
                "<" => {
                    let val = parse_filter_value(value_str);
                    json!({ "range": { field: { "lt": val } } })
                }
                "<=" => {
                    let val = parse_filter_value(value_str);
                    json!({ "range": { field: { "lte": val } } })
                }
                _ => continue,
            });
        }
    }

    None
}

/// Parse a filter value string into a serde_json::Value, detecting booleans
/// and numbers.
fn parse_filter_value(s: &str) -> Value {
    match s {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => {
            if let Ok(n) = s.parse::<i64>() {
                Value::Number(n.into())
            } else if let Ok(n) = s.parse::<f64>() {
                serde_json::Number::from_f64(n)
                    .map(Value::Number)
                    .unwrap_or_else(|| Value::String(s.to_string()))
            } else {
                Value::String(s.to_string())
            }
        }
    }
}

/// Translate Meilisearch-style sort specs into OpenSearch sort clauses.
///
/// Input format: `["field:asc", "field:desc"]`
/// Output: `[{"field": {"order": "asc"}}, ...]`
///
/// For text fields with keyword sub-fields, the `.keyword` suffix is added
/// automatically.
fn translate_sort(specs: &[&str]) -> Vec<Value> {
    let text_fields_with_keyword = ["name", "version", "key", "repository_name"];

    specs
        .iter()
        .filter_map(|spec| {
            let parts: Vec<&str> = spec.splitn(2, ':').collect();
            if parts.is_empty() {
                return None;
            }
            let field = parts[0].trim();
            let order = parts.get(1).map(|s| s.trim()).unwrap_or("asc");

            let sort_field = if text_fields_with_keyword.contains(&field) {
                format!("{}.keyword", field)
            } else {
                field.to_string()
            };

            Some(json!({ sort_field: { "order": order } }))
        })
        .collect()
}

/// Parse an OpenSearch search response body into [`SearchResults`].
fn parse_search_response<T: for<'de> Deserialize<'de>>(
    query: &str,
    body: &Value,
) -> Result<SearchResults<T>> {
    let took = body["took"].as_u64().unwrap_or(0) as usize;
    let total_hits = body["hits"]["total"]["value"].as_u64().unwrap_or(0) as usize;

    let hits: Vec<T> = body["hits"]["hits"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|hit| serde_json::from_value::<T>(hit["_source"].clone()).ok())
                .collect()
        })
        .unwrap_or_default();

    Ok(SearchResults {
        hits,
        total_hits,
        processing_time_ms: took,
        query: query.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use serde_json::json;

    fn opensearch_service_source() -> &'static str {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/services/opensearch_service.rs"
        ))
    }

    fn function_source<'a>(source: &'a str, fn_name: &str) -> &'a str {
        let needle = format!("fn {}(", fn_name);
        let start = source
            .find(&needle)
            .unwrap_or_else(|| panic!("failed to find function {fn_name}"));
        let remainder = &source[start..];
        // Find the next function definition or end of impl block as boundary
        let end = remainder[1..]
            .find("\n    pub ")
            .or_else(|| remainder[1..].find("\n}"))
            .map(|i| i + 1)
            .unwrap_or(remainder.len());
        &remainder[..end]
    }

    // -----------------------------------------------------------------------
    // function_source helper tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_function_source_extracts_correct_boundary_for_last_method() {
        let source = function_source(opensearch_service_source(), "full_reindex");
        assert!(
            source.contains("full_reindex_artifacts"),
            "full_reindex body should reference full_reindex_artifacts"
        );
        assert!(
            !source.contains("struct ArtifactRow"),
            "full_reindex should not leak past the impl block into struct definitions"
        );
    }

    // -----------------------------------------------------------------------
    // Constructor tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_new_returns_result() {
        let source = function_source(opensearch_service_source(), "new");
        assert!(
            source.contains("-> Result<Self>"),
            "OpenSearchService::new should return Result<Self>"
        );
    }

    #[test]
    fn test_new_with_invalid_url() {
        let result = OpenSearchService::new("not a url", None, None, false);
        assert!(result.is_err(), "Invalid URL should produce an error");
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("Invalid OpenSearch URL"),
            "Error should mention invalid URL: {}",
            err_msg
        );
    }

    #[test]
    fn test_new_with_valid_url() {
        let result = OpenSearchService::new("http://localhost:9200", None, None, false);
        assert!(result.is_ok(), "Valid URL should create a service");
    }

    #[test]
    fn test_new_with_credentials() {
        let result = OpenSearchService::new(
            "https://opensearch.example.com:9200",
            Some("admin"),
            Some("admin"),
            true,
        );
        assert!(
            result.is_ok(),
            "Should construct with username, password, and allow_invalid_certs"
        );
    }

    // -----------------------------------------------------------------------
    // Constants tests
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Index prefix (#3669)
    // -----------------------------------------------------------------------

    /// The default constructor must keep the historical unprefixed names, so
    /// an existing deployment sees no change on upgrade.
    #[test]
    fn test_new_without_prefix_keeps_historical_index_names() {
        let svc = OpenSearchService::new("http://localhost:9200", None, None, false)
            .expect("construction should succeed");
        assert_eq!(svc.artifacts_index(), "artifacts");
        assert_eq!(svc.repositories_index(), "repositories");
    }

    /// An explicit empty prefix is equivalent to no prefix.
    #[test]
    fn test_empty_prefix_matches_default() {
        let svc =
            OpenSearchService::new_with_prefix("http://localhost:9200", None, None, false, "")
                .expect("empty prefix is valid");
        assert_eq!(svc.artifacts_index(), "artifacts");
        assert_eq!(svc.repositories_index(), "repositories");
    }

    /// A configured prefix namespaces both indexes.
    #[test]
    fn test_prefix_namespaces_both_indexes() {
        let svc = OpenSearchService::new_with_prefix(
            "http://localhost:9200",
            None,
            None,
            false,
            "ak-prod-",
        )
        .expect("valid prefix");
        assert_eq!(svc.artifacts_index(), "ak-prod-artifacts");
        assert_eq!(svc.repositories_index(), "ak-prod-repositories");
    }

    /// Two instances with different prefixes must not share an index — the
    /// whole point of #3669.
    #[test]
    fn test_distinct_prefixes_do_not_collide() {
        let a =
            OpenSearchService::new_with_prefix("http://localhost:9200", None, None, false, "prod-")
                .unwrap();
        let b = OpenSearchService::new_with_prefix(
            "http://localhost:9200",
            None,
            None,
            false,
            "staging-",
        )
        .unwrap();
        assert_ne!(a.artifacts_index(), b.artifacts_index());
        assert_ne!(a.repositories_index(), b.repositories_index());
    }

    #[test]
    fn test_validate_index_prefix_accepts_empty_and_plain() {
        assert!(validate_index_prefix("").is_ok());
        assert!(validate_index_prefix("ak-prod-").is_ok());
        assert!(validate_index_prefix("team.a-").is_ok());
        assert!(
            validate_index_prefix("ak_prod-").is_ok(),
            "underscore is only barred as the FIRST char"
        );
    }

    #[test]
    fn test_validate_index_prefix_rejects_uppercase() {
        let err = validate_index_prefix("AK-Prod-").expect_err("uppercase must be rejected");
        assert!(
            err.to_string().contains("lowercase"),
            "error should name the rule, got: {err}"
        );
    }

    #[test]
    fn test_validate_index_prefix_rejects_whitespace() {
        assert!(validate_index_prefix("ak prod-").is_err());
        assert!(validate_index_prefix("ak\tprod-").is_err());
    }

    #[test]
    fn test_validate_index_prefix_rejects_forbidden_chars() {
        for bad in [
            "a/b-", "a\\b-", "a*b-", "a?b-", "a\"b-", "a<b-", "a>b-", "a|b-", "a,b-", "a#b-",
        ] {
            assert!(
                validate_index_prefix(bad).is_err(),
                "prefix {bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn test_validate_index_prefix_rejects_bad_leading_char() {
        for bad in ["-ak-", "_ak-", "+ak-"] {
            assert!(
                validate_index_prefix(bad).is_err(),
                "prefix {bad:?} should be rejected"
            );
        }
    }

    /// An invalid prefix must fail at construction, not silently at first use.
    #[test]
    fn test_new_with_invalid_prefix_fails_construction() {
        let result =
            OpenSearchService::new_with_prefix("http://localhost:9200", None, None, false, "BAD-");
        assert!(result.is_err(), "invalid prefix must fail fast");
    }

    // Visibility filter (#3670)
    // -----------------------------------------------------------------------

    /// Admin means no restriction: no filter clause is emitted at all.
    #[test]
    fn test_visibility_filter_admin_has_no_clause() {
        assert!(visibility_filter_clause(&AccessScope::Admin).is_none());
    }

    /// A restricted scope emits a `terms` clause on `repository_id`, which is
    /// mapped as `keyword` so the match is exact.
    #[test]
    fn test_visibility_filter_restricted_emits_terms_on_repository_id() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let clause = visibility_filter_clause(&AccessScope::Restricted(vec![a, b]))
            .expect("restricted scope must emit a clause");

        let ids = clause["terms"]["repository_id"]
            .as_array()
            .expect("terms value must be an array");
        assert_eq!(ids.len(), 2);
        assert!(ids.iter().any(|v| v == &json!(a.to_string())));
        assert!(ids.iter().any(|v| v == &json!(b.to_string())));
    }

    /// The filter must never key off the denormalised `is_public` flag, which
    /// goes stale when a repository's visibility changes (only the repository
    /// document is reindexed, not its artifacts). Pinning this because keying
    /// on `is_public` would serve private artifacts to anonymous callers.
    #[test]
    fn test_visibility_filter_never_uses_is_public() {
        let clause = visibility_filter_clause(&AccessScope::Restricted(vec![Uuid::new_v4()]))
            .expect("clause");
        let rendered = clause.to_string();
        assert!(
            !rendered.contains("is_public"),
            "visibility must be enforced on repository_id, not the stale indexed \
             is_public flag, got: {rendered}"
        );
    }

    /// An empty allowlist must return nothing. `search_artifacts`
    /// short-circuits before querying, so this pins the deny-by-default shape
    /// rather than relying on OpenSearch's handling of an empty `terms` array.
    #[test]
    fn test_empty_restricted_scope_is_deny_by_default() {
        let scope = AccessScope::Restricted(vec![]);
        assert!(
            matches!(&scope, AccessScope::Restricted(ids) if ids.is_empty()),
            "the short-circuit search_artifacts uses must match an empty allowlist"
        );
        // And the scope itself grants nothing.
        assert!(!scope.grants(Uuid::new_v4()));
    }

    /// #6469: `remove_artifacts` sends one `_bulk` of delete actions per
    /// BATCH_SIZE ids against the artifacts index, and a `not_found` item is
    /// success while any other per-item failure is not.
    #[tokio::test]
    async fn test_remove_artifacts_sends_bulk_deletes_per_batch_6469() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/artifacts/_bulk"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "errors": true,
                "items": [{ "delete": { "status": 404, "result": "not_found" } }]
            })))
            .mount(&server)
            .await;
        let svc = OpenSearchService::new(&server.uri(), None, None, false).expect("service");
        let ids: Vec<Uuid> = (0..BATCH_SIZE + 1).map(|_| Uuid::new_v4()).collect();
        svc.remove_artifacts(&ids)
            .await
            .expect("not_found items are success");

        let requests = server.received_requests().await.unwrap_or_default();
        assert_eq!(requests.len(), 2, "one _bulk per BATCH_SIZE ids");
        let mut sent = Vec::new();
        for r in &requests {
            for line in std::str::from_utf8(&r.body).unwrap().lines() {
                let action: Value = serde_json::from_str(line).unwrap();
                assert_eq!(action["delete"]["_index"], "artifacts");
                sent.push(action["delete"]["_id"].as_str().unwrap().to_string());
            }
        }
        let want: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
        assert_eq!(sent, want, "every id is deleted exactly once, in order");

        svc.remove_artifacts(&[]).await.expect("empty is a no-op");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);

        assert_eq!(
            bulk_delete_failures(&json!({"errors": true, "items": [
                {"delete": {"status": 200}}, {"delete": {"status": 404}},
                {"delete": {"status": 429}}, {"delete": {}}
            ]})),
            2
        );
        assert_eq!(bulk_delete_failures(&json!({"errors": false})), 0);
        assert_eq!(bulk_delete_failures(&json!({})), 0);
    }

    /// Canned OpenSearch `_search` response carrying one artifact hit.
    fn one_hit_response(repo_id: &str) -> serde_json::Value {
        json!({
            "took": 5,
            "hits": {
                "total": { "value": 1 },
                "hits": [{
                    "_source": {
                        "id": "8f14e45f-ceea-467a-9575-1b1cf3f1e111",
                        "name": "lodash",
                        "path": "lodash/-/lodash-4.17.21.tgz",
                        "version": "4.17.21",
                        "format": "npm",
                        "repository_id": repo_id,
                        "repository_key": "npm-remote",
                        "repository_name": "npm remote",
                        "content_type": "application/octet-stream",
                        "size_bytes": 1234,
                        "download_count": 7,
                        "is_public": true,
                        "created_at": 1_700_000_000
                    }
                }]
            }
        })
    }

    /// An empty allowlist must return no results **without querying the
    /// cluster** — deny-by-default that does not depend on how OpenSearch
    /// treats an empty `terms` array. Asserted by pointing the service at a
    /// mock server and requiring it received zero requests.
    #[tokio::test]
    async fn test_search_artifacts_empty_scope_returns_early_without_querying() {
        use wiremock::MockServer;

        let server = MockServer::start().await;
        let svc = OpenSearchService::new(&server.uri(), None, None, false).expect("service");

        let results = svc
            .search_artifacts(
                "lodash",
                None,
                None,
                10,
                0,
                &AccessScope::Restricted(vec![]),
            )
            .await
            .expect("empty scope must succeed, not error");

        assert!(results.hits.is_empty());
        assert_eq!(results.total_hits, 0);
        assert_eq!(results.query, "lodash");
        assert!(
            server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty(),
            "an empty allowlist must not reach the cluster at all"
        );
    }

    /// A restricted scope must put a `terms` filter on `repository_id` into the
    /// request actually sent to OpenSearch. Asserted against the wire body
    /// rather than the function's source text.
    #[tokio::test]
    async fn test_search_artifacts_sends_repository_id_filter_on_the_wire() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let repo = Uuid::new_v4();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(one_hit_response(&repo.to_string())),
            )
            .mount(&server)
            .await;

        let svc = OpenSearchService::new(&server.uri(), None, None, false).expect("service");
        let results = svc
            .search_artifacts(
                "lodash",
                None,
                None,
                10,
                0,
                &AccessScope::Restricted(vec![repo]),
            )
            .await
            .expect("search should succeed");

        assert_eq!(results.total_hits, 1);
        assert_eq!(results.hits.len(), 1);
        assert_eq!(results.hits[0].name, "lodash");

        let reqs = server.received_requests().await.expect("requests recorded");
        let body: Value = serde_json::from_slice(&reqs[0].body).expect("request body is JSON");
        let filters = body["query"]["bool"]["filter"]
            .as_array()
            .expect("filter must be an array");
        let terms = filters
            .iter()
            .find(|c| c.get("terms").is_some())
            .expect("a terms filter must be present");
        assert_eq!(
            terms["terms"]["repository_id"],
            json!([repo.to_string()]),
            "visibility must be filtered on repository_id"
        );
        assert!(
            !body.to_string().contains("is_public"),
            "the query must never filter on the stale indexed is_public flag"
        );
    }

    /// Admin scope means no restriction: the request carries no `terms` filter.
    #[tokio::test]
    async fn test_search_artifacts_admin_scope_sends_no_repository_filter() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(one_hit_response(&Uuid::new_v4().to_string())),
            )
            .mount(&server)
            .await;

        let svc = OpenSearchService::new(&server.uri(), None, None, false).expect("service");
        svc.search_artifacts("lodash", None, None, 10, 0, &AccessScope::Admin)
            .await
            .expect("search should succeed");

        let reqs = server.received_requests().await.expect("requests recorded");
        let body: Value = serde_json::from_slice(&reqs[0].body).expect("request body is JSON");
        let filters = body["query"]["bool"]["filter"]
            .as_array()
            .expect("filter must be an array");
        assert!(
            filters.iter().all(|c| c.get("terms").is_none()),
            "admin scope must not emit a repository_id terms filter, got {filters:?}"
        );
    }

    /// A non-2xx from the cluster is an error the caller can fall back on, not
    /// a silently empty result set.
    #[tokio::test]
    async fn test_search_artifacts_upstream_failure_is_an_error() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503).set_body_string("unavailable"))
            .mount(&server)
            .await;

        let svc = OpenSearchService::new(&server.uri(), None, None, false).expect("service");
        let err = svc
            .search_artifacts("lodash", None, None, 10, 0, &AccessScope::Admin)
            .await
            .expect_err("a 503 must surface as an error so the caller can fall back");
        assert!(err.to_string().contains("503"), "got: {err}");
    }

    #[test]
    fn test_constants() {
        assert_eq!(ARTIFACTS_INDEX, "artifacts");
        assert_eq!(REPOSITORIES_INDEX, "repositories");
        assert_eq!(BATCH_SIZE, 1000);
    }

    // -----------------------------------------------------------------------
    // Pagination page_size derived from BATCH_SIZE
    // -----------------------------------------------------------------------

    #[test]
    fn test_batch_size_fits_i64_for_pagination() {
        let page_size: i64 = BATCH_SIZE as i64;
        assert_eq!(page_size, 1000);
        assert!(page_size > 0);
    }

    #[test]
    fn test_full_reindex_artifacts_uses_cursor_pagination_without_offset() {
        let source = function_source(opensearch_service_source(), "full_reindex_artifacts");

        assert!(
            source.contains("a.id > $1"),
            "artifact reindex should paginate from the last indexed id"
        );
        assert!(
            !source.contains("OFFSET"),
            "artifact reindex should not use OFFSET pagination on a live table"
        );
    }

    #[test]
    fn test_full_reindex_repositories_uses_cursor_pagination_without_offset() {
        let source = function_source(opensearch_service_source(), "full_reindex_repositories");

        assert!(
            source.contains("id > $1"),
            "repository reindex should paginate from the last indexed id"
        );
        assert!(
            !source.contains("OFFSET"),
            "repository reindex should not use OFFSET pagination on a live table"
        );
    }

    #[test]
    fn test_full_reindex_artifacts_scopes_download_count_aggregation_to_batch() {
        let source = function_source(opensearch_service_source(), "full_reindex_artifacts");

        assert!(
            source.contains("WHERE artifact_id = ANY($1)"),
            "download counts should be aggregated only for the current artifact batch"
        );
        assert!(
            !source.contains("LEFT JOIN ("),
            "artifact reindex should not use a full-table subquery JOIN for download counts"
        );
    }

    #[test]
    fn test_artifact_document_from_row_zero_download_count() {
        let now = Utc::now();
        let row = ArtifactRow {
            id: Uuid::new_v4(),
            name: "no-downloads".to_string(),
            path: "pkg/no-downloads".to_string(),
            version: None,
            content_type: "application/octet-stream".to_string(),
            size_bytes: 64,
            created_at: now,
            repository_id: Uuid::new_v4(),
            repository_key: "generic-local".to_string(),
            repository_name: "Generic".to_string(),
            format: "generic".to_string(),
            is_public: false,
        };
        let doc = artifact_document_from_row(row, 0);
        assert_eq!(doc.download_count, 0);
        assert!(!doc.is_public);
    }

    #[test]
    fn test_full_reindex_artifacts_errors_include_progress_context() {
        let source = function_source(opensearch_service_source(), "full_reindex_artifacts");
        assert!(
            source.contains("after {} documents"),
            "artifact reindex errors should include the count of documents indexed so far"
        );
    }

    #[test]
    fn test_full_reindex_repositories_errors_include_progress_context() {
        let source = function_source(opensearch_service_source(), "full_reindex_repositories");
        assert!(
            source.contains("after {} documents"),
            "repository reindex errors should include the count of documents indexed so far"
        );
    }

    #[test]
    fn test_full_reindex_artifacts_logs_batch_progress() {
        let source = function_source(opensearch_service_source(), "full_reindex_artifacts");
        assert!(
            source.contains("Indexed artifact batch"),
            "artifact reindex should log progress after each batch"
        );
    }

    #[test]
    fn test_full_reindex_repositories_logs_batch_progress() {
        let source = function_source(opensearch_service_source(), "full_reindex_repositories");
        assert!(
            source.contains("Indexed repository batch"),
            "repository reindex should log progress after each batch"
        );
    }

    #[test]
    fn test_full_reindex_artifacts_returns_count() {
        let source = function_source(opensearch_service_source(), "full_reindex_artifacts");
        assert!(
            source.contains("Result<usize>"),
            "full_reindex_artifacts should return Result<usize>"
        );
    }

    #[test]
    fn test_full_reindex_repositories_returns_count() {
        let source = function_source(opensearch_service_source(), "full_reindex_repositories");
        assert!(
            source.contains("Result<usize>"),
            "full_reindex_repositories should return Result<usize>"
        );
    }

    #[test]
    fn test_full_reindex_logs_phase_completion() {
        let source = function_source(opensearch_service_source(), "full_reindex");
        assert!(
            source.contains("Artifact reindex phase complete"),
            "full_reindex should log when the artifact phase completes before starting repositories"
        );
    }

    #[test]
    fn test_artifact_row_to_document_mapping_preserves_all_fields() {
        let now = Utc::now();
        let id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();

        let row = ArtifactRow {
            id,
            name: "lib".to_string(),
            path: "org/lib/1.0/lib-1.0.jar".to_string(),
            version: Some("1.0".to_string()),
            content_type: "application/java-archive".to_string(),
            size_bytes: 4096,
            created_at: now,
            repository_id: repo_id,
            repository_key: "maven-local".to_string(),
            repository_name: "Maven Local".to_string(),
            format: "maven".to_string(),
            is_public: true,
        };

        let doc = artifact_document_from_row(row, 5);

        assert_eq!(doc.id, id.to_string());
        assert_eq!(doc.repository_id, repo_id.to_string());
        assert_eq!(doc.size_bytes, 4096);
        assert_eq!(doc.download_count, 5);
        assert!(doc.is_public);
        assert_eq!(doc.created_at, now.timestamp());
    }

    #[test]
    fn test_repository_row_to_document_mapping_preserves_all_fields() {
        let now = Utc::now();
        let id = Uuid::new_v4();

        let row = RepositoryRow {
            id,
            name: "NPM Local".to_string(),
            key: "npm-local".to_string(),
            description: Some("Local NPM".to_string()),
            format: "npm".to_string(),
            repo_type: "local".to_string(),
            is_public: false,
            created_at: now,
        };

        let doc = repository_document_from_row(row);

        assert_eq!(doc.id, id.to_string());
        assert!(!doc.is_public);
        assert_eq!(doc.description, Some("Local NPM".to_string()));
        assert_eq!(doc.created_at, now.timestamp());
    }

    // -----------------------------------------------------------------------
    // ArtifactDocument serialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifact_document_serialization() {
        let doc = ArtifactDocument {
            id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            name: "my-artifact".to_string(),
            path: "com/example/my-artifact/1.0.0/my-artifact-1.0.0.jar".to_string(),
            version: Some("1.0.0".to_string()),
            format: "maven".to_string(),
            repository_id: "repo-id-123".to_string(),
            repository_key: "maven-central".to_string(),
            repository_name: "Maven Central".to_string(),
            content_type: "application/java-archive".to_string(),
            size_bytes: 1024 * 1024,
            download_count: 42,
            is_public: true,
            created_at: 1700000000,
        };

        let json = serde_json::to_string(&doc).unwrap();
        assert!(json.contains("\"name\":\"my-artifact\""));
        assert!(json.contains("\"version\":\"1.0.0\""));
        assert!(json.contains("\"format\":\"maven\""));
        assert!(json.contains("\"download_count\":42"));
        assert!(json.contains("\"size_bytes\":1048576"));
        assert!(json.contains("\"is_public\":true"));
    }

    #[test]
    fn test_artifact_document_deserialization() {
        let json_val = json!({
            "id": "abc-123",
            "name": "pkg",
            "path": "pkg/1.0",
            "version": null,
            "format": "npm",
            "repository_id": "repo-1",
            "repository_key": "npm-local",
            "repository_name": "NPM Local",
            "content_type": "application/gzip",
            "size_bytes": 512,
            "download_count": 0,
            "is_public": false,
            "created_at": 1700000000
        });

        let doc: ArtifactDocument = serde_json::from_value(json_val).unwrap();
        assert_eq!(doc.id, "abc-123");
        assert_eq!(doc.name, "pkg");
        assert!(doc.version.is_none());
        assert_eq!(doc.format, "npm");
        assert_eq!(doc.size_bytes, 512);
        assert_eq!(doc.download_count, 0);
        assert!(!doc.is_public);
    }

    #[test]
    fn test_artifact_document_roundtrip() {
        let doc = ArtifactDocument {
            id: "test-id".to_string(),
            name: "test-name".to_string(),
            path: "test/path".to_string(),
            version: Some("2.0.0".to_string()),
            format: "docker".to_string(),
            repository_id: "repo".to_string(),
            repository_key: "docker-local".to_string(),
            repository_name: "Docker Local".to_string(),
            content_type: "application/vnd.oci.image.manifest.v1+json".to_string(),
            size_bytes: 0,
            download_count: 100,
            is_public: true,
            created_at: 1234567890,
        };

        let json = serde_json::to_string(&doc).unwrap();
        let deserialized: ArtifactDocument = serde_json::from_str(&json).unwrap();

        assert_eq!(doc.id, deserialized.id);
        assert_eq!(doc.name, deserialized.name);
        assert_eq!(doc.path, deserialized.path);
        assert_eq!(doc.version, deserialized.version);
        assert_eq!(doc.format, deserialized.format);
        assert_eq!(doc.repository_id, deserialized.repository_id);
        assert_eq!(doc.repository_key, deserialized.repository_key);
        assert_eq!(doc.repository_name, deserialized.repository_name);
        assert_eq!(doc.content_type, deserialized.content_type);
        assert_eq!(doc.size_bytes, deserialized.size_bytes);
        assert_eq!(doc.download_count, deserialized.download_count);
        assert_eq!(doc.is_public, deserialized.is_public);
        assert_eq!(doc.created_at, deserialized.created_at);
    }

    #[test]
    fn test_artifact_document_clone() {
        let doc = ArtifactDocument {
            id: "id".to_string(),
            name: "name".to_string(),
            path: "path".to_string(),
            version: None,
            format: "generic".to_string(),
            repository_id: "repo".to_string(),
            repository_key: "key".to_string(),
            repository_name: "name".to_string(),
            content_type: "application/octet-stream".to_string(),
            size_bytes: 100,
            download_count: 0,
            is_public: false,
            created_at: 0,
        };
        let cloned = doc.clone();
        assert_eq!(doc.id, cloned.id);
        assert_eq!(doc.name, cloned.name);
        assert_eq!(doc.is_public, cloned.is_public);
    }

    // -----------------------------------------------------------------------
    // RepositoryDocument serialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_repository_document_serialization() {
        let doc = RepositoryDocument {
            id: "repo-id".to_string(),
            name: "My Repository".to_string(),
            key: "my-repo".to_string(),
            description: Some("A test repository".to_string()),
            format: "maven".to_string(),
            repo_type: "local".to_string(),
            is_public: true,
            created_at: 1700000000,
        };

        let json = serde_json::to_string(&doc).unwrap();
        assert!(json.contains("\"name\":\"My Repository\""));
        assert!(json.contains("\"key\":\"my-repo\""));
        assert!(json.contains("\"is_public\":true"));
        assert!(json.contains("\"format\":\"maven\""));
        assert!(json.contains("\"repo_type\":\"local\""));
    }

    #[test]
    fn test_repository_document_deserialization() {
        let json_val = json!({
            "id": "repo-1",
            "name": "NPM Repo",
            "key": "npm-local",
            "description": null,
            "format": "npm",
            "repo_type": "remote",
            "is_public": false,
            "created_at": 1700000000
        });

        let doc: RepositoryDocument = serde_json::from_value(json_val).unwrap();
        assert_eq!(doc.name, "NPM Repo");
        assert_eq!(doc.key, "npm-local");
        assert!(doc.description.is_none());
        assert!(!doc.is_public);
    }

    #[test]
    fn test_repository_document_roundtrip() {
        let doc = RepositoryDocument {
            id: "test".to_string(),
            name: "Test".to_string(),
            key: "test-key".to_string(),
            description: Some("desc".to_string()),
            format: "docker".to_string(),
            repo_type: "virtual".to_string(),
            is_public: false,
            created_at: 999,
        };
        let json = serde_json::to_string(&doc).unwrap();
        let deserialized: RepositoryDocument = serde_json::from_str(&json).unwrap();
        assert_eq!(doc.id, deserialized.id);
        assert_eq!(doc.name, deserialized.name);
        assert_eq!(doc.key, deserialized.key);
        assert_eq!(doc.description, deserialized.description);
        assert_eq!(doc.format, deserialized.format);
        assert_eq!(doc.repo_type, deserialized.repo_type);
        assert_eq!(doc.is_public, deserialized.is_public);
        assert_eq!(doc.created_at, deserialized.created_at);
    }

    #[test]
    fn test_repository_document_clone() {
        let doc = RepositoryDocument {
            id: "id".to_string(),
            name: "name".to_string(),
            key: "key".to_string(),
            description: None,
            format: "pypi".to_string(),
            repo_type: "local".to_string(),
            is_public: true,
            created_at: 0,
        };
        let cloned = doc.clone();
        assert_eq!(doc.id, cloned.id);
        assert_eq!(doc.is_public, cloned.is_public);
    }

    // -----------------------------------------------------------------------
    // SearchResults serialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_results_serialization_empty() {
        let results: SearchResults<ArtifactDocument> = SearchResults {
            hits: vec![],
            total_hits: 0,
            processing_time_ms: 5,
            query: "test".to_string(),
        };

        let json = serde_json::to_string(&results).unwrap();
        assert!(json.contains("\"hits\":[]"));
        assert!(json.contains("\"total_hits\":0"));
        assert!(json.contains("\"processing_time_ms\":5"));
        assert!(json.contains("\"query\":\"test\""));
    }

    #[test]
    fn test_search_results_serialization_with_hits() {
        let doc = ArtifactDocument {
            id: "1".to_string(),
            name: "artifact1".to_string(),
            path: "a/b".to_string(),
            version: Some("1.0".to_string()),
            format: "npm".to_string(),
            repository_id: "r".to_string(),
            repository_key: "k".to_string(),
            repository_name: "n".to_string(),
            content_type: "application/gzip".to_string(),
            size_bytes: 100,
            download_count: 10,
            is_public: true,
            created_at: 0,
        };

        let results = SearchResults {
            hits: vec![doc],
            total_hits: 1,
            processing_time_ms: 12,
            query: "artifact".to_string(),
        };

        let json = serde_json::to_string(&results).unwrap();
        assert!(json.contains("\"total_hits\":1"));
        assert!(json.contains("\"name\":\"artifact1\""));
    }

    #[test]
    fn test_search_results_clone() {
        let results: SearchResults<RepositoryDocument> = SearchResults {
            hits: vec![],
            total_hits: 0,
            processing_time_ms: 0,
            query: "q".to_string(),
        };
        let cloned = results.clone();
        assert_eq!(results.total_hits, cloned.total_hits);
        assert_eq!(results.query, cloned.query);
    }

    // -----------------------------------------------------------------------
    // ArtifactRow construction tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifact_row_to_document_conversion() {
        let now = Utc::now();
        let id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();

        let row = ArtifactRow {
            id,
            name: "my-lib".to_string(),
            path: "org/my-lib/1.0/my-lib-1.0.jar".to_string(),
            version: Some("1.0".to_string()),
            content_type: "application/java-archive".to_string(),
            size_bytes: 2048,
            created_at: now,
            repository_id: repo_id,
            repository_key: "maven-local".to_string(),
            repository_name: "Maven Local".to_string(),
            format: "maven".to_string(),
            is_public: true,
        };

        let doc = artifact_document_from_row(row, 7);

        assert_eq!(doc.id, id.to_string());
        assert_eq!(doc.name, "my-lib");
        assert_eq!(doc.version, Some("1.0".to_string()));
        assert_eq!(doc.repository_key, "maven-local");
        assert_eq!(doc.download_count, 7);
        assert!(doc.is_public);
        assert_eq!(doc.created_at, now.timestamp());
    }

    // -----------------------------------------------------------------------
    // RepositoryRow to document conversion tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_repository_row_to_document_conversion() {
        let now = Utc::now();
        let id = Uuid::new_v4();

        let row = RepositoryRow {
            id,
            name: "Docker Local".to_string(),
            key: "docker-local".to_string(),
            description: Some("Local docker repo".to_string()),
            format: "docker".to_string(),
            repo_type: "local".to_string(),
            is_public: true,
            created_at: now,
        };

        let doc = repository_document_from_row(row);

        assert_eq!(doc.id, id.to_string());
        assert_eq!(doc.name, "Docker Local");
        assert_eq!(doc.key, "docker-local");
        assert_eq!(doc.description, Some("Local docker repo".to_string()));
        assert!(doc.is_public);
    }

    // -----------------------------------------------------------------------
    // build_artifact_batch tests
    // -----------------------------------------------------------------------

    fn make_artifact_row(id: Uuid) -> ArtifactRow {
        ArtifactRow {
            id,
            name: format!("artifact-{}", &id.to_string()[..8]),
            path: format!("pkg/{id}"),
            version: Some("1.0.0".to_string()),
            content_type: "application/octet-stream".to_string(),
            size_bytes: 256,
            created_at: Utc::now(),
            repository_id: Uuid::new_v4(),
            repository_key: "generic-local".to_string(),
            repository_name: "Generic".to_string(),
            format: "generic".to_string(),
            is_public: true,
        }
    }

    #[test]
    fn test_build_artifact_batch_empty() {
        let docs = build_artifact_batch(vec![], &HashMap::new());
        assert!(docs.is_empty());
    }

    #[test]
    fn test_build_artifact_batch_mixed_downloads() {
        let id_with = Uuid::new_v4();
        let id_without = Uuid::new_v4();
        let rows = vec![make_artifact_row(id_with), make_artifact_row(id_without)];

        let mut counts = HashMap::new();
        counts.insert(id_with, 42);

        let docs = build_artifact_batch(rows, &counts);
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0].download_count, 42);
        assert_eq!(
            docs[1].download_count, 0,
            "missing download count defaults to 0"
        );
    }

    #[test]
    fn test_build_artifact_batch_all_have_downloads() {
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        let id3 = Uuid::new_v4();
        let rows = vec![
            make_artifact_row(id1),
            make_artifact_row(id2),
            make_artifact_row(id3),
        ];

        let mut counts = HashMap::new();
        counts.insert(id1, 10);
        counts.insert(id2, 20);
        counts.insert(id3, 30);

        let docs = build_artifact_batch(rows, &counts);
        assert_eq!(docs.len(), 3);
        assert_eq!(docs[0].download_count, 10);
        assert_eq!(docs[1].download_count, 20);
        assert_eq!(docs[2].download_count, 30);
    }

    // -----------------------------------------------------------------------
    // build_repository_batch tests
    // -----------------------------------------------------------------------

    fn make_repository_row(id: Uuid) -> RepositoryRow {
        RepositoryRow {
            id,
            name: format!("repo-{}", &id.to_string()[..8]),
            key: format!("repo-{}", &id.to_string()[..8]),
            description: None,
            format: "generic".to_string(),
            repo_type: "local".to_string(),
            is_public: true,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn test_build_repository_batch_empty() {
        let docs = build_repository_batch(vec![]);
        assert!(docs.is_empty());
    }

    #[test]
    fn test_build_repository_batch_multiple() {
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        let rows = vec![make_repository_row(id1), make_repository_row(id2)];

        let docs = build_repository_batch(rows);
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0].id, id1.to_string());
        assert_eq!(docs[1].id, id2.to_string());
    }

    // -----------------------------------------------------------------------
    // Filter translation tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_translate_filter_simple_equality() {
        let clauses = translate_filter("format = maven");
        assert_eq!(clauses.len(), 1);
        assert_eq!(clauses[0], json!({ "term": { "format": "maven" } }));
    }

    #[test]
    fn test_translate_filter_compound_and() {
        let clauses = translate_filter("format = maven AND repository_key = libs-release");
        assert_eq!(clauses.len(), 2);
        assert_eq!(clauses[0], json!({ "term": { "format": "maven" } }));
        assert_eq!(
            clauses[1],
            json!({ "term": { "repository_key": "libs-release" } })
        );
    }

    #[test]
    fn test_translate_filter_inequality() {
        let clauses = translate_filter("format != docker");
        assert_eq!(clauses.len(), 1);
        assert_eq!(
            clauses[0],
            json!({ "bool": { "must_not": [{ "term": { "format": "docker" } }] } })
        );
    }

    #[test]
    fn test_translate_filter_range_gt() {
        let clauses = translate_filter("size_bytes > 1024");
        assert_eq!(clauses.len(), 1);
        assert_eq!(
            clauses[0],
            json!({ "range": { "size_bytes": { "gt": 1024 } } })
        );
    }

    #[test]
    fn test_translate_filter_range_gte() {
        let clauses = translate_filter("size_bytes >= 1024");
        assert_eq!(clauses.len(), 1);
        assert_eq!(
            clauses[0],
            json!({ "range": { "size_bytes": { "gte": 1024 } } })
        );
    }

    #[test]
    fn test_translate_filter_range_lt() {
        let clauses = translate_filter("created_at < 1700000000");
        assert_eq!(clauses.len(), 1);
        assert_eq!(
            clauses[0],
            json!({ "range": { "created_at": { "lt": 1700000000_i64 } } })
        );
    }

    #[test]
    fn test_translate_filter_range_lte() {
        let clauses = translate_filter("created_at <= 1700000000");
        assert_eq!(clauses.len(), 1);
        assert_eq!(
            clauses[0],
            json!({ "range": { "created_at": { "lte": 1700000000_i64 } } })
        );
    }

    #[test]
    fn test_translate_filter_boolean_value() {
        let clauses = translate_filter("is_public = true");
        assert_eq!(clauses.len(), 1);
        assert_eq!(clauses[0], json!({ "term": { "is_public": true } }));

        let clauses = translate_filter("is_public = false");
        assert_eq!(clauses.len(), 1);
        assert_eq!(clauses[0], json!({ "term": { "is_public": false } }));
    }

    #[test]
    fn test_translate_filter_empty_string() {
        let clauses = translate_filter("");
        assert!(clauses.is_empty());
    }

    // -----------------------------------------------------------------------
    // Sort translation tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_translate_sort_single_desc() {
        let sort = translate_sort(&["created_at:desc"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "created_at": { "order": "desc" } }));
    }

    #[test]
    fn test_translate_sort_single_asc() {
        let sort = translate_sort(&["size_bytes:asc"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "size_bytes": { "order": "asc" } }));
    }

    #[test]
    fn test_translate_sort_text_field_uses_keyword() {
        let sort = translate_sort(&["name:asc"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "name.keyword": { "order": "asc" } }));
    }

    #[test]
    fn test_translate_sort_multiple() {
        let sort = translate_sort(&["name:desc", "created_at:asc"]);
        assert_eq!(sort.len(), 2);
        assert_eq!(sort[0], json!({ "name.keyword": { "order": "desc" } }));
        assert_eq!(sort[1], json!({ "created_at": { "order": "asc" } }));
    }

    #[test]
    fn test_translate_sort_no_order_defaults_to_asc() {
        let sort = translate_sort(&["download_count"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "download_count": { "order": "asc" } }));
    }

    #[test]
    fn test_translate_sort_empty() {
        let sort = translate_sort(&[]);
        assert!(sort.is_empty());
    }

    // -----------------------------------------------------------------------
    // parse_search_response tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_search_response_empty_hits() {
        let body = json!({
            "took": 5,
            "hits": {
                "total": { "value": 0 },
                "hits": []
            }
        });

        let result: SearchResults<ArtifactDocument> = parse_search_response("test", &body).unwrap();
        assert_eq!(result.total_hits, 0);
        assert_eq!(result.processing_time_ms, 5);
        assert_eq!(result.query, "test");
        assert!(result.hits.is_empty());
    }

    #[test]
    fn test_parse_search_response_with_hits() {
        let body = json!({
            "took": 12,
            "hits": {
                "total": { "value": 1 },
                "hits": [
                    {
                        "_id": "abc",
                        "_source": {
                            "id": "abc",
                            "name": "my-repo",
                            "key": "my-repo",
                            "description": null,
                            "format": "npm",
                            "repo_type": "local",
                            "is_public": true,
                            "created_at": 1700000000
                        }
                    }
                ]
            }
        });

        let result: SearchResults<RepositoryDocument> =
            parse_search_response("npm", &body).unwrap();
        assert_eq!(result.total_hits, 1);
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].name, "my-repo");
    }

    // -----------------------------------------------------------------------
    // parse_filter_value tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_filter_value_bool() {
        assert_eq!(parse_filter_value("true"), Value::Bool(true));
        assert_eq!(parse_filter_value("false"), Value::Bool(false));
    }

    #[test]
    fn test_parse_filter_value_integer() {
        assert_eq!(parse_filter_value("42"), json!(42));
        assert_eq!(parse_filter_value("0"), json!(0));
        assert_eq!(parse_filter_value("-1"), json!(-1));
    }

    #[test]
    fn test_parse_filter_value_string() {
        assert_eq!(parse_filter_value("maven"), json!("maven"));
        assert_eq!(parse_filter_value("libs-release"), json!("libs-release"));
    }

    // -----------------------------------------------------------------------
    // Index body validation tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifacts_index_body_has_path_hierarchy_tokenizer() {
        let body = OpenSearchService::artifacts_index_body();
        let tokenizer_type = body["settings"]["analysis"]["tokenizer"]["path_tokenizer"]["type"]
            .as_str()
            .unwrap();
        assert_eq!(tokenizer_type, "path_hierarchy");
    }

    #[test]
    fn test_artifacts_index_body_has_edge_ngram_filter() {
        let body = OpenSearchService::artifacts_index_body();
        let filter_type = body["settings"]["analysis"]["filter"]["edge_ngram_filter"]["type"]
            .as_str()
            .unwrap();
        assert_eq!(filter_type, "edge_ngram");
    }

    #[test]
    fn test_artifacts_index_body_has_is_public_mapping() {
        let body = OpenSearchService::artifacts_index_body();
        let is_public_type = body["mappings"]["properties"]["is_public"]["type"]
            .as_str()
            .unwrap();
        assert_eq!(is_public_type, "boolean");
    }

    #[test]
    fn test_repositories_index_body_has_name_ngram_analyzer() {
        let body = OpenSearchService::repositories_index_body();
        let analyzer = &body["settings"]["analysis"]["analyzer"]["name_ngram_analyzer"];
        assert_eq!(analyzer["tokenizer"].as_str().unwrap(), "standard");
        let filters = analyzer["filter"].as_array().unwrap();
        assert!(filters.contains(&json!("edge_ngram_filter")));
    }

    // -----------------------------------------------------------------------
    // HasId trait tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifact_document_has_id() {
        let doc = ArtifactDocument {
            id: "test-id-123".to_string(),
            name: "n".to_string(),
            path: "p".to_string(),
            version: None,
            format: "generic".to_string(),
            repository_id: "r".to_string(),
            repository_key: "k".to_string(),
            repository_name: "n".to_string(),
            content_type: "a".to_string(),
            size_bytes: 0,
            download_count: 0,
            is_public: false,
            created_at: 0,
        };
        assert_eq!(doc.doc_id(), "test-id-123");
    }

    #[test]
    fn test_repository_document_has_id() {
        let doc = RepositoryDocument {
            id: "repo-id-456".to_string(),
            name: "n".to_string(),
            key: "k".to_string(),
            description: None,
            format: "npm".to_string(),
            repo_type: "local".to_string(),
            is_public: false,
            created_at: 0,
        };
        assert_eq!(doc.doc_id(), "repo-id-456");
    }

    // -----------------------------------------------------------------------
    // build_artifact_batch: edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_artifact_batch_single_row() {
        let id = Uuid::new_v4();
        let rows = vec![make_artifact_row(id)];
        let mut counts = HashMap::new();
        counts.insert(id, 99);
        let docs = build_artifact_batch(rows, &counts);
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].download_count, 99);
        assert_eq!(docs[0].id, id.to_string());
    }

    #[test]
    fn test_build_artifact_batch_no_download_counts_at_all() {
        let rows = vec![
            make_artifact_row(Uuid::new_v4()),
            make_artifact_row(Uuid::new_v4()),
            make_artifact_row(Uuid::new_v4()),
        ];
        let docs = build_artifact_batch(rows, &HashMap::new());
        assert_eq!(docs.len(), 3);
        for doc in &docs {
            assert_eq!(doc.download_count, 0);
        }
    }

    #[test]
    fn test_build_artifact_batch_preserves_order() {
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        let id3 = Uuid::new_v4();
        let rows = vec![
            make_artifact_row(id1),
            make_artifact_row(id2),
            make_artifact_row(id3),
        ];
        let docs = build_artifact_batch(rows, &HashMap::new());
        assert_eq!(docs[0].id, id1.to_string());
        assert_eq!(docs[1].id, id2.to_string());
        assert_eq!(docs[2].id, id3.to_string());
    }

    #[test]
    fn test_build_artifact_batch_large_download_count() {
        let id = Uuid::new_v4();
        let rows = vec![make_artifact_row(id)];
        let mut counts = HashMap::new();
        counts.insert(id, i64::MAX);
        let docs = build_artifact_batch(rows, &counts);
        assert_eq!(docs[0].download_count, i64::MAX);
    }

    // -----------------------------------------------------------------------
    // build_repository_batch: edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_repository_batch_single() {
        let id = Uuid::new_v4();
        let rows = vec![make_repository_row(id)];
        let docs = build_repository_batch(rows);
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].id, id.to_string());
    }

    #[test]
    fn test_build_repository_batch_preserves_order() {
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        let id3 = Uuid::new_v4();
        let id4 = Uuid::new_v4();
        let rows = vec![
            make_repository_row(id1),
            make_repository_row(id2),
            make_repository_row(id3),
            make_repository_row(id4),
        ];
        let docs = build_repository_batch(rows);
        assert_eq!(docs.len(), 4);
        assert_eq!(docs[0].id, id1.to_string());
        assert_eq!(docs[1].id, id2.to_string());
        assert_eq!(docs[2].id, id3.to_string());
        assert_eq!(docs[3].id, id4.to_string());
    }

    // -----------------------------------------------------------------------
    // artifact_document_from_row: edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifact_document_from_row_none_version() {
        let row = ArtifactRow {
            id: Uuid::new_v4(),
            name: "no-version".to_string(),
            path: "pkg/no-version".to_string(),
            version: None,
            content_type: "application/octet-stream".to_string(),
            size_bytes: 0,
            created_at: Utc::now(),
            repository_id: Uuid::new_v4(),
            repository_key: "generic-local".to_string(),
            repository_name: "Generic".to_string(),
            format: "generic".to_string(),
            is_public: true,
        };
        let doc = artifact_document_from_row(row, 0);
        assert!(doc.version.is_none());
        assert_eq!(doc.size_bytes, 0);
    }

    #[test]
    fn test_artifact_document_from_row_large_size() {
        let row = ArtifactRow {
            id: Uuid::new_v4(),
            name: "big-file".to_string(),
            path: "pkg/big-file".to_string(),
            version: Some("2.0.0".to_string()),
            content_type: "application/gzip".to_string(),
            size_bytes: 10_737_418_240, // 10 GB
            created_at: Utc::now(),
            repository_id: Uuid::new_v4(),
            repository_key: "npm-local".to_string(),
            repository_name: "NPM".to_string(),
            format: "npm".to_string(),
            is_public: false,
        };
        let doc = artifact_document_from_row(row, 500);
        assert_eq!(doc.size_bytes, 10_737_418_240);
        assert_eq!(doc.download_count, 500);
        assert!(!doc.is_public);
    }

    #[test]
    fn test_artifact_document_from_row_timestamp_conversion() {
        let ts = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let row = ArtifactRow {
            id: Uuid::new_v4(),
            name: "ts-test".to_string(),
            path: "pkg/ts-test".to_string(),
            version: None,
            content_type: "text/plain".to_string(),
            size_bytes: 1,
            created_at: ts,
            repository_id: Uuid::new_v4(),
            repository_key: "generic-local".to_string(),
            repository_name: "Generic".to_string(),
            format: "generic".to_string(),
            is_public: true,
        };
        let doc = artifact_document_from_row(row, 0);
        assert_eq!(doc.created_at, 1_700_000_000);
    }

    // -----------------------------------------------------------------------
    // repository_document_from_row: edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_repository_document_from_row_none_description() {
        let row = RepositoryRow {
            id: Uuid::new_v4(),
            name: "No Desc".to_string(),
            key: "no-desc".to_string(),
            description: None,
            format: "pypi".to_string(),
            repo_type: "remote".to_string(),
            is_public: false,
            created_at: Utc::now(),
        };
        let doc = repository_document_from_row(row);
        assert!(doc.description.is_none());
        assert_eq!(doc.repo_type, "remote");
    }

    #[test]
    fn test_repository_document_from_row_empty_description() {
        let row = RepositoryRow {
            id: Uuid::new_v4(),
            name: "Empty Desc".to_string(),
            key: "empty-desc".to_string(),
            description: Some("".to_string()),
            format: "cargo".to_string(),
            repo_type: "local".to_string(),
            is_public: true,
            created_at: Utc::now(),
        };
        let doc = repository_document_from_row(row);
        assert_eq!(doc.description, Some("".to_string()));
    }

    #[test]
    fn test_repository_document_from_row_timestamp_conversion() {
        let ts = chrono::DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let row = RepositoryRow {
            id: Uuid::new_v4(),
            name: "TS Repo".to_string(),
            key: "ts-repo".to_string(),
            description: Some("Testing timestamps".to_string()),
            format: "docker".to_string(),
            repo_type: "virtual".to_string(),
            is_public: true,
            created_at: ts,
        };
        let doc = repository_document_from_row(row);
        assert_eq!(doc.created_at, 1_600_000_000);
    }

    // -----------------------------------------------------------------------
    // parse_search_response: comprehensive tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_search_response_missing_hits_array() {
        let body = json!({
            "took": 3,
            "hits": {
                "total": { "value": 0 }
            }
        });
        let result: SearchResults<ArtifactDocument> =
            parse_search_response("query", &body).unwrap();
        assert!(result.hits.is_empty());
        assert_eq!(result.total_hits, 0);
    }

    #[test]
    fn test_parse_search_response_missing_took() {
        let body = json!({
            "hits": {
                "total": { "value": 0 },
                "hits": []
            }
        });
        let result: SearchResults<ArtifactDocument> = parse_search_response("q", &body).unwrap();
        assert_eq!(result.processing_time_ms, 0);
    }

    #[test]
    fn test_parse_search_response_missing_total() {
        let body = json!({
            "took": 7,
            "hits": {
                "hits": []
            }
        });
        let result: SearchResults<RepositoryDocument> = parse_search_response("q", &body).unwrap();
        assert_eq!(result.total_hits, 0);
    }

    #[test]
    fn test_parse_search_response_malformed_source_skipped() {
        let body = json!({
            "took": 2,
            "hits": {
                "total": { "value": 2 },
                "hits": [
                    {
                        "_id": "good",
                        "_source": {
                            "id": "good",
                            "name": "Good Repo",
                            "key": "good-repo",
                            "description": null,
                            "format": "npm",
                            "repo_type": "local",
                            "is_public": true,
                            "created_at": 1700000000
                        }
                    },
                    {
                        "_id": "bad",
                        "_source": {
                            "totally": "wrong shape"
                        }
                    }
                ]
            }
        });
        let result: SearchResults<RepositoryDocument> =
            parse_search_response("mixed", &body).unwrap();
        assert_eq!(result.hits.len(), 1, "malformed _source should be skipped");
        assert_eq!(result.hits[0].name, "Good Repo");
        assert_eq!(result.total_hits, 2);
    }

    #[test]
    fn test_parse_search_response_multiple_artifact_hits() {
        let body = json!({
            "took": 15,
            "hits": {
                "total": { "value": 3 },
                "hits": [
                    {
                        "_id": "a1",
                        "_source": {
                            "id": "a1",
                            "name": "artifact-1",
                            "path": "pkg/a1",
                            "version": "1.0",
                            "format": "maven",
                            "repository_id": "r1",
                            "repository_key": "maven-local",
                            "repository_name": "Maven Local",
                            "content_type": "application/java-archive",
                            "size_bytes": 100,
                            "download_count": 5,
                            "is_public": true,
                            "created_at": 1700000000
                        }
                    },
                    {
                        "_id": "a2",
                        "_source": {
                            "id": "a2",
                            "name": "artifact-2",
                            "path": "pkg/a2",
                            "version": "2.0",
                            "format": "npm",
                            "repository_id": "r2",
                            "repository_key": "npm-local",
                            "repository_name": "NPM Local",
                            "content_type": "application/gzip",
                            "size_bytes": 200,
                            "download_count": 10,
                            "is_public": false,
                            "created_at": 1700000001
                        }
                    },
                    {
                        "_id": "a3",
                        "_source": {
                            "id": "a3",
                            "name": "artifact-3",
                            "path": "pkg/a3",
                            "version": null,
                            "format": "pypi",
                            "repository_id": "r3",
                            "repository_key": "pypi-local",
                            "repository_name": "PyPI Local",
                            "content_type": "application/x-tar",
                            "size_bytes": 300,
                            "download_count": 0,
                            "is_public": true,
                            "created_at": 1700000002
                        }
                    }
                ]
            }
        });
        let result: SearchResults<ArtifactDocument> =
            parse_search_response("artifact", &body).unwrap();
        assert_eq!(result.total_hits, 3);
        assert_eq!(result.hits.len(), 3);
        assert_eq!(result.hits[0].name, "artifact-1");
        assert_eq!(result.hits[1].name, "artifact-2");
        assert_eq!(result.hits[2].name, "artifact-3");
        assert_eq!(result.processing_time_ms, 15);
    }

    #[test]
    fn test_parse_search_response_preserves_query_string() {
        let body = json!({
            "took": 1,
            "hits": { "total": { "value": 0 }, "hits": [] }
        });
        let result: SearchResults<ArtifactDocument> =
            parse_search_response("my complex query", &body).unwrap();
        assert_eq!(result.query, "my complex query");
    }

    #[test]
    fn test_parse_search_response_empty_query_string() {
        let body = json!({
            "took": 0,
            "hits": { "total": { "value": 0 }, "hits": [] }
        });
        let result: SearchResults<RepositoryDocument> = parse_search_response("", &body).unwrap();
        assert_eq!(result.query, "");
    }

    #[test]
    fn test_parse_search_response_large_total_hits() {
        let body = json!({
            "took": 50,
            "hits": {
                "total": { "value": 100000 },
                "hits": []
            }
        });
        let result: SearchResults<ArtifactDocument> =
            parse_search_response("search", &body).unwrap();
        assert_eq!(result.total_hits, 100000);
        assert!(result.hits.is_empty());
    }

    // -----------------------------------------------------------------------
    // translate_filter: comprehensive edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_translate_filter_triple_and() {
        let clauses = translate_filter(
            "format = maven AND is_public = true AND repository_key = libs-release",
        );
        assert_eq!(clauses.len(), 3);
        assert_eq!(clauses[0], json!({ "term": { "format": "maven" } }));
        assert_eq!(clauses[1], json!({ "term": { "is_public": true } }));
        assert_eq!(
            clauses[2],
            json!({ "term": { "repository_key": "libs-release" } })
        );
    }

    #[test]
    fn test_translate_filter_range_with_both_bounds_separate() {
        let lower = translate_filter("size_bytes >= 100");
        let upper = translate_filter("size_bytes <= 9999");
        assert_eq!(lower.len(), 1);
        assert_eq!(upper.len(), 1);
        assert_eq!(
            lower[0],
            json!({ "range": { "size_bytes": { "gte": 100 } } })
        );
        assert_eq!(
            upper[0],
            json!({ "range": { "size_bytes": { "lte": 9999 } } })
        );
    }

    #[test]
    fn test_translate_filter_range_combined_with_and() {
        let clauses = translate_filter("size_bytes >= 100 AND size_bytes < 5000");
        assert_eq!(clauses.len(), 2);
        assert_eq!(
            clauses[0],
            json!({ "range": { "size_bytes": { "gte": 100 } } })
        );
        assert_eq!(
            clauses[1],
            json!({ "range": { "size_bytes": { "lt": 5000 } } })
        );
    }

    #[test]
    fn test_translate_filter_quoted_value_single_quotes() {
        let clauses = translate_filter("format = 'docker'");
        assert_eq!(clauses.len(), 1);
        assert_eq!(clauses[0], json!({ "term": { "format": "docker" } }));
    }

    #[test]
    fn test_translate_filter_quoted_value_double_quotes() {
        let clauses = translate_filter("format = \"docker\"");
        assert_eq!(clauses.len(), 1);
        assert_eq!(clauses[0], json!({ "term": { "format": "docker" } }));
    }

    #[test]
    fn test_translate_filter_whitespace_only() {
        let clauses = translate_filter("   ");
        assert!(clauses.is_empty());
    }

    #[test]
    fn test_translate_filter_inequality_with_boolean() {
        let clauses = translate_filter("is_public != true");
        assert_eq!(clauses.len(), 1);
        assert_eq!(
            clauses[0],
            json!({ "bool": { "must_not": [{ "term": { "is_public": true } }] } })
        );
    }

    #[test]
    fn test_translate_filter_inequality_with_integer() {
        let clauses = translate_filter("download_count != 0");
        assert_eq!(clauses.len(), 1);
        assert_eq!(
            clauses[0],
            json!({ "bool": { "must_not": [{ "term": { "download_count": 0 } }] } })
        );
    }

    #[test]
    fn test_translate_filter_gt_with_negative_number() {
        let clauses = translate_filter("size_bytes > -1");
        assert_eq!(clauses.len(), 1);
        assert_eq!(
            clauses[0],
            json!({ "range": { "size_bytes": { "gt": -1 } } })
        );
    }

    #[test]
    fn test_translate_filter_string_with_hyphens() {
        let clauses = translate_filter("repository_key = my-repo-name");
        assert_eq!(clauses.len(), 1);
        assert_eq!(
            clauses[0],
            json!({ "term": { "repository_key": "my-repo-name" } })
        );
    }

    #[test]
    fn test_translate_filter_four_conditions() {
        let clauses = translate_filter(
            "format = maven AND is_public = true AND size_bytes > 0 AND download_count >= 10",
        );
        assert_eq!(clauses.len(), 4);
    }

    // -----------------------------------------------------------------------
    // parse_single_filter: direct tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_single_filter_equality() {
        let result = parse_single_filter("format = maven");
        assert!(result.is_some());
        assert_eq!(result.unwrap(), json!({ "term": { "format": "maven" } }));
    }

    #[test]
    fn test_parse_single_filter_not_equal() {
        let result = parse_single_filter("format != docker");
        assert!(result.is_some());
        assert_eq!(
            result.unwrap(),
            json!({ "bool": { "must_not": [{ "term": { "format": "docker" } }] } })
        );
    }

    #[test]
    fn test_parse_single_filter_gt() {
        let result = parse_single_filter("size_bytes > 512");
        assert!(result.is_some());
        assert_eq!(
            result.unwrap(),
            json!({ "range": { "size_bytes": { "gt": 512 } } })
        );
    }

    #[test]
    fn test_parse_single_filter_gte() {
        let result = parse_single_filter("created_at >= 1000");
        assert!(result.is_some());
        assert_eq!(
            result.unwrap(),
            json!({ "range": { "created_at": { "gte": 1000 } } })
        );
    }

    #[test]
    fn test_parse_single_filter_lt() {
        let result = parse_single_filter("download_count < 50");
        assert!(result.is_some());
        assert_eq!(
            result.unwrap(),
            json!({ "range": { "download_count": { "lt": 50 } } })
        );
    }

    #[test]
    fn test_parse_single_filter_lte() {
        let result = parse_single_filter("size_bytes <= 2048");
        assert!(result.is_some());
        assert_eq!(
            result.unwrap(),
            json!({ "range": { "size_bytes": { "lte": 2048 } } })
        );
    }

    #[test]
    fn test_parse_single_filter_no_operator() {
        let result = parse_single_filter("just some text");
        // "just some text" does not contain any operator in a meaningful position
        // The function tries to find operators and may or may not match depending
        // on whitespace. If it finds "=" or similar, it would try to parse.
        // "just some text" has no = != >= <= > < so result should be None.
        assert!(result.is_none());
    }

    #[test]
    fn test_parse_single_filter_boolean_true() {
        let result = parse_single_filter("is_public = true");
        assert!(result.is_some());
        assert_eq!(result.unwrap(), json!({ "term": { "is_public": true } }));
    }

    #[test]
    fn test_parse_single_filter_boolean_false() {
        let result = parse_single_filter("is_public = false");
        assert!(result.is_some());
        assert_eq!(result.unwrap(), json!({ "term": { "is_public": false } }));
    }

    // -----------------------------------------------------------------------
    // parse_filter_value: comprehensive tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_filter_value_large_integer() {
        assert_eq!(parse_filter_value("1700000000"), json!(1_700_000_000_i64));
    }

    #[test]
    fn test_parse_filter_value_negative_integer() {
        assert_eq!(parse_filter_value("-100"), json!(-100));
    }

    #[test]
    fn test_parse_filter_value_zero() {
        assert_eq!(parse_filter_value("0"), json!(0));
    }

    #[test]
    fn test_parse_filter_value_float() {
        let val = parse_filter_value("2.5");
        assert!(val.is_number());
        assert_eq!(val.as_f64().unwrap(), 2.5);
    }

    #[test]
    fn test_parse_filter_value_negative_float() {
        let val = parse_filter_value("-0.5");
        assert!(val.is_number());
        assert_eq!(val.as_f64().unwrap(), -0.5);
    }

    #[test]
    fn test_parse_filter_value_string_with_dots() {
        let val = parse_filter_value("com.example.artifact");
        assert_eq!(val, json!("com.example.artifact"));
    }

    #[test]
    fn test_parse_filter_value_string_with_slashes() {
        let val = parse_filter_value("org/example/lib");
        assert_eq!(val, json!("org/example/lib"));
    }

    #[test]
    fn test_parse_filter_value_empty_string() {
        let val = parse_filter_value("");
        assert_eq!(val, json!(""));
    }

    #[test]
    fn test_parse_filter_value_string_true_case_sensitive() {
        // "True" (capitalized) should be treated as string, not bool
        assert_eq!(parse_filter_value("True"), json!("True"));
    }

    #[test]
    fn test_parse_filter_value_string_false_case_sensitive() {
        assert_eq!(parse_filter_value("False"), json!("False"));
    }

    // -----------------------------------------------------------------------
    // translate_sort: comprehensive tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_translate_sort_version_field_uses_keyword() {
        let sort = translate_sort(&["version:desc"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "version.keyword": { "order": "desc" } }));
    }

    #[test]
    fn test_translate_sort_key_field_uses_keyword() {
        let sort = translate_sort(&["key:asc"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "key.keyword": { "order": "asc" } }));
    }

    #[test]
    fn test_translate_sort_repository_name_uses_keyword() {
        let sort = translate_sort(&["repository_name:desc"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(
            sort[0],
            json!({ "repository_name.keyword": { "order": "desc" } })
        );
    }

    #[test]
    fn test_translate_sort_format_no_keyword() {
        let sort = translate_sort(&["format:asc"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "format": { "order": "asc" } }));
    }

    #[test]
    fn test_translate_sort_size_bytes_no_keyword() {
        let sort = translate_sort(&["size_bytes:desc"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "size_bytes": { "order": "desc" } }));
    }

    #[test]
    fn test_translate_sort_download_count_no_keyword() {
        let sort = translate_sort(&["download_count:desc"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "download_count": { "order": "desc" } }));
    }

    #[test]
    fn test_translate_sort_is_public_no_keyword() {
        let sort = translate_sort(&["is_public:asc"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "is_public": { "order": "asc" } }));
    }

    #[test]
    fn test_translate_sort_three_fields() {
        let sort = translate_sort(&["name:asc", "created_at:desc", "size_bytes:asc"]);
        assert_eq!(sort.len(), 3);
        assert_eq!(sort[0], json!({ "name.keyword": { "order": "asc" } }));
        assert_eq!(sort[1], json!({ "created_at": { "order": "desc" } }));
        assert_eq!(sort[2], json!({ "size_bytes": { "order": "asc" } }));
    }

    #[test]
    fn test_translate_sort_field_without_colon_defaults_asc() {
        let sort = translate_sort(&["created_at"]);
        assert_eq!(sort.len(), 1);
        assert_eq!(sort[0], json!({ "created_at": { "order": "asc" } }));
    }

    // -----------------------------------------------------------------------
    // Index body validation: deep structure tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifacts_index_body_shard_count() {
        let body = OpenSearchService::artifacts_index_body();
        assert_eq!(body["settings"]["number_of_shards"], json!(1));
    }

    #[test]
    fn test_artifacts_index_body_replica_count() {
        let body = OpenSearchService::artifacts_index_body();
        assert_eq!(body["settings"]["number_of_replicas"], json!(0));
    }

    #[test]
    fn test_artifacts_index_body_name_ngram_analyzer_config() {
        let body = OpenSearchService::artifacts_index_body();
        let analyzer = &body["settings"]["analysis"]["analyzer"]["name_ngram_analyzer"];
        assert_eq!(analyzer["tokenizer"], json!("standard"));
        let filters = analyzer["filter"].as_array().unwrap();
        assert!(filters.contains(&json!("lowercase")));
        assert!(filters.contains(&json!("edge_ngram_filter")));
    }

    #[test]
    fn test_artifacts_index_body_edge_ngram_min_max() {
        let body = OpenSearchService::artifacts_index_body();
        let filter = &body["settings"]["analysis"]["filter"]["edge_ngram_filter"];
        assert_eq!(filter["min_gram"], json!(2));
        assert_eq!(filter["max_gram"], json!(20));
    }

    #[test]
    fn test_artifacts_index_body_path_analyzer_config() {
        let body = OpenSearchService::artifacts_index_body();
        let analyzer = &body["settings"]["analysis"]["analyzer"]["path_analyzer"];
        assert_eq!(analyzer["tokenizer"], json!("path_tokenizer"));
    }

    #[test]
    fn test_artifacts_index_body_id_is_keyword() {
        let body = OpenSearchService::artifacts_index_body();
        assert_eq!(
            body["mappings"]["properties"]["id"]["type"],
            json!("keyword")
        );
    }

    #[test]
    fn test_artifacts_index_body_name_is_text_with_keyword_subfield() {
        let body = OpenSearchService::artifacts_index_body();
        let name = &body["mappings"]["properties"]["name"];
        assert_eq!(name["type"], json!("text"));
        assert_eq!(name["fields"]["keyword"]["type"], json!("keyword"));
    }

    #[test]
    fn test_artifacts_index_body_name_uses_ngram_analyzer() {
        let body = OpenSearchService::artifacts_index_body();
        let name = &body["mappings"]["properties"]["name"];
        assert_eq!(name["analyzer"], json!("name_ngram_analyzer"));
        assert_eq!(name["search_analyzer"], json!("standard"));
    }

    #[test]
    fn test_artifacts_index_body_path_uses_path_analyzer() {
        let body = OpenSearchService::artifacts_index_body();
        let path = &body["mappings"]["properties"]["path"];
        assert_eq!(path["analyzer"], json!("path_analyzer"));
        assert_eq!(path["fields"]["keyword"]["type"], json!("keyword"));
    }

    #[test]
    fn test_artifacts_index_body_format_is_keyword() {
        let body = OpenSearchService::artifacts_index_body();
        assert_eq!(
            body["mappings"]["properties"]["format"]["type"],
            json!("keyword")
        );
    }

    #[test]
    fn test_artifacts_index_body_size_bytes_is_long() {
        let body = OpenSearchService::artifacts_index_body();
        assert_eq!(
            body["mappings"]["properties"]["size_bytes"]["type"],
            json!("long")
        );
    }

    #[test]
    fn test_artifacts_index_body_download_count_is_long() {
        let body = OpenSearchService::artifacts_index_body();
        assert_eq!(
            body["mappings"]["properties"]["download_count"]["type"],
            json!("long")
        );
    }

    #[test]
    fn test_artifacts_index_body_created_at_is_long() {
        let body = OpenSearchService::artifacts_index_body();
        assert_eq!(
            body["mappings"]["properties"]["created_at"]["type"],
            json!("long")
        );
    }

    #[test]
    fn test_artifacts_index_body_content_type_is_keyword() {
        let body = OpenSearchService::artifacts_index_body();
        assert_eq!(
            body["mappings"]["properties"]["content_type"]["type"],
            json!("keyword")
        );
    }

    #[test]
    fn test_artifacts_index_body_repository_id_is_keyword() {
        let body = OpenSearchService::artifacts_index_body();
        assert_eq!(
            body["mappings"]["properties"]["repository_id"]["type"],
            json!("keyword")
        );
    }

    #[test]
    fn test_artifacts_index_body_repository_key_is_keyword() {
        let body = OpenSearchService::artifacts_index_body();
        assert_eq!(
            body["mappings"]["properties"]["repository_key"]["type"],
            json!("keyword")
        );
    }

    #[test]
    fn test_artifacts_index_body_version_is_text_with_keyword() {
        let body = OpenSearchService::artifacts_index_body();
        let version = &body["mappings"]["properties"]["version"];
        assert_eq!(version["type"], json!("text"));
        assert_eq!(version["fields"]["keyword"]["type"], json!("keyword"));
    }

    #[test]
    fn test_artifacts_index_body_repository_name_is_text_with_keyword() {
        let body = OpenSearchService::artifacts_index_body();
        let rn = &body["mappings"]["properties"]["repository_name"];
        assert_eq!(rn["type"], json!("text"));
        assert_eq!(rn["fields"]["keyword"]["type"], json!("keyword"));
    }

    #[test]
    fn test_repositories_index_body_shard_count() {
        let body = OpenSearchService::repositories_index_body();
        assert_eq!(body["settings"]["number_of_shards"], json!(1));
    }

    #[test]
    fn test_repositories_index_body_replica_count() {
        let body = OpenSearchService::repositories_index_body();
        assert_eq!(body["settings"]["number_of_replicas"], json!(0));
    }

    #[test]
    fn test_repositories_index_body_edge_ngram_min_max() {
        let body = OpenSearchService::repositories_index_body();
        let filter = &body["settings"]["analysis"]["filter"]["edge_ngram_filter"];
        assert_eq!(filter["min_gram"], json!(2));
        assert_eq!(filter["max_gram"], json!(20));
    }

    #[test]
    fn test_repositories_index_body_id_is_keyword() {
        let body = OpenSearchService::repositories_index_body();
        assert_eq!(
            body["mappings"]["properties"]["id"]["type"],
            json!("keyword")
        );
    }

    #[test]
    fn test_repositories_index_body_name_uses_ngram_analyzer() {
        let body = OpenSearchService::repositories_index_body();
        let name = &body["mappings"]["properties"]["name"];
        assert_eq!(name["analyzer"], json!("name_ngram_analyzer"));
        assert_eq!(name["search_analyzer"], json!("standard"));
    }

    #[test]
    fn test_repositories_index_body_key_is_text_with_keyword() {
        let body = OpenSearchService::repositories_index_body();
        let key = &body["mappings"]["properties"]["key"];
        assert_eq!(key["type"], json!("text"));
        assert_eq!(key["fields"]["keyword"]["type"], json!("keyword"));
    }

    #[test]
    fn test_repositories_index_body_description_is_text() {
        let body = OpenSearchService::repositories_index_body();
        assert_eq!(
            body["mappings"]["properties"]["description"]["type"],
            json!("text")
        );
    }

    #[test]
    fn test_repositories_index_body_format_is_keyword() {
        let body = OpenSearchService::repositories_index_body();
        assert_eq!(
            body["mappings"]["properties"]["format"]["type"],
            json!("keyword")
        );
    }

    #[test]
    fn test_repositories_index_body_repo_type_is_keyword() {
        let body = OpenSearchService::repositories_index_body();
        assert_eq!(
            body["mappings"]["properties"]["repo_type"]["type"],
            json!("keyword")
        );
    }

    #[test]
    fn test_repositories_index_body_is_public_is_boolean() {
        let body = OpenSearchService::repositories_index_body();
        assert_eq!(
            body["mappings"]["properties"]["is_public"]["type"],
            json!("boolean")
        );
    }

    #[test]
    fn test_repositories_index_body_created_at_is_long() {
        let body = OpenSearchService::repositories_index_body();
        assert_eq!(
            body["mappings"]["properties"]["created_at"]["type"],
            json!("long")
        );
    }

    // -----------------------------------------------------------------------
    // Constructor variants
    // -----------------------------------------------------------------------

    #[test]
    fn test_new_with_only_username_no_password() {
        // Only username but no password: should still construct (auth not applied)
        let result = OpenSearchService::new("http://localhost:9200", Some("admin"), None, false);
        assert!(result.is_ok());
    }

    #[test]
    fn test_new_with_only_password_no_username() {
        let result = OpenSearchService::new("http://localhost:9200", None, Some("secret"), false);
        assert!(result.is_ok());
    }

    #[test]
    fn test_new_with_https_url() {
        let result = OpenSearchService::new("https://search.example.com:9200", None, None, false);
        assert!(result.is_ok());
    }

    #[test]
    fn test_new_with_allow_invalid_certs_no_auth() {
        let result = OpenSearchService::new("https://localhost:9200", None, None, true);
        assert!(result.is_ok());
    }

    #[test]
    fn test_new_empty_url() {
        let result = OpenSearchService::new("", None, None, false);
        assert!(result.is_err());
    }

    #[test]
    fn test_new_url_with_path() {
        let result = OpenSearchService::new("http://localhost:9200/prefix", None, None, false);
        assert!(result.is_ok());
    }

    // -----------------------------------------------------------------------
    // Debug impl
    // -----------------------------------------------------------------------

    #[test]
    fn test_opensearch_service_debug_does_not_leak_credentials() {
        let service = OpenSearchService::new(
            "http://localhost:9200",
            Some("admin"),
            Some("supersecret"),
            false,
        )
        .unwrap();
        let debug_str = format!("{:?}", service);
        assert!(debug_str.contains("OpenSearchService"));
        assert!(debug_str.contains("<OpenSearch>"));
        assert!(!debug_str.contains("supersecret"));
        assert!(!debug_str.contains("admin"));
    }

    // -----------------------------------------------------------------------
    // Source-code analysis tests: verify async methods contain expected patterns
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_artifacts_uses_multi_match() {
        let source = function_source(opensearch_service_source(), "search_artifacts");
        assert!(
            source.contains("multi_match"),
            "search_artifacts should use multi_match query"
        );
    }

    #[test]
    fn test_search_artifacts_uses_fuzziness() {
        let source = function_source(opensearch_service_source(), "search_artifacts");
        assert!(
            source.contains("fuzziness"),
            "search_artifacts should enable fuzziness for typo tolerance"
        );
    }

    #[test]
    fn test_search_artifacts_uses_match_all_for_empty_query() {
        let source = function_source(opensearch_service_source(), "search_artifacts");
        assert!(
            source.contains("match_all"),
            "search_artifacts should use match_all for empty queries"
        );
    }

    #[test]
    fn test_search_artifacts_tracks_total_hits() {
        let source = function_source(opensearch_service_source(), "search_artifacts");
        assert!(
            source.contains("track_total_hits"),
            "search_artifacts should set track_total_hits for accurate totals"
        );
    }

    #[test]
    fn test_search_artifacts_boosts_name_field() {
        let source = function_source(opensearch_service_source(), "search_artifacts");
        assert!(
            source.contains("name^3"),
            "search_artifacts should boost the name field"
        );
    }

    #[test]
    fn test_search_artifacts_boosts_path_field() {
        let source = function_source(opensearch_service_source(), "search_artifacts");
        assert!(
            source.contains("path^2"),
            "search_artifacts should boost the path field"
        );
    }

    #[test]
    fn test_search_repositories_uses_multi_match() {
        let source = function_source(opensearch_service_source(), "search_repositories");
        assert!(
            source.contains("multi_match"),
            "search_repositories should use multi_match query"
        );
    }

    #[test]
    fn test_search_repositories_uses_fuzziness() {
        let source = function_source(opensearch_service_source(), "search_repositories");
        assert!(
            source.contains("fuzziness"),
            "search_repositories should enable fuzziness"
        );
    }

    #[test]
    fn test_search_repositories_boosts_name_field() {
        let source = function_source(opensearch_service_source(), "search_repositories");
        assert!(
            source.contains("name^3"),
            "search_repositories should boost the name field"
        );
    }

    #[test]
    fn test_search_repositories_boosts_key_field() {
        let source = function_source(opensearch_service_source(), "search_repositories");
        assert!(
            source.contains("key^2"),
            "search_repositories should boost the key field"
        );
    }

    #[test]
    fn test_search_repositories_uses_match_all_for_empty_query() {
        let source = function_source(opensearch_service_source(), "search_repositories");
        assert!(
            source.contains("match_all"),
            "search_repositories should use match_all for empty queries"
        );
    }

    #[test]
    fn test_bulk_index_uses_bulk_api() {
        let source = opensearch_service_source();
        assert!(
            source.contains("BulkParts"),
            "bulk_index should use the _bulk endpoint"
        );
    }

    #[test]
    fn test_bulk_index_returns_early_for_empty() {
        let source = opensearch_service_source();
        assert!(
            source.contains("if docs.is_empty()"),
            "bulk_index should short-circuit on empty input"
        );
    }

    #[test]
    fn test_bulk_index_checks_per_item_errors() {
        let source = opensearch_service_source();
        // The bulk_index method checks the "errors" field in the response
        assert!(
            source.contains("errors\"].as_bool()"),
            "bulk_index should check for per-item errors in bulk response"
        );
    }

    #[test]
    fn test_remove_artifact_treats_404_as_success() {
        let source = function_source(opensearch_service_source(), "remove_artifact");
        assert!(
            source.contains("404"),
            "remove_artifact should treat 404 as success (document already deleted)"
        );
    }

    #[test]
    fn test_remove_repository_treats_404_as_success() {
        let source = function_source(opensearch_service_source(), "remove_repository");
        assert!(
            source.contains("404"),
            "remove_repository should treat 404 as success (document already deleted)"
        );
    }

    #[test]
    fn test_index_artifact_uses_index_parts() {
        let source = function_source(opensearch_service_source(), "index_artifact");
        assert!(
            source.contains("IndexParts::IndexId"),
            "index_artifact should use IndexParts::IndexId to upsert by ID"
        );
    }

    #[test]
    fn test_index_repository_uses_index_parts() {
        let source = function_source(opensearch_service_source(), "index_repository");
        assert!(
            source.contains("IndexParts::IndexId"),
            "index_repository should use IndexParts::IndexId to upsert by ID"
        );
    }

    #[test]
    fn test_set_refresh_interval_uses_put_settings() {
        let source = function_source(opensearch_service_source(), "set_refresh_interval");
        assert!(
            source.contains("put_settings"),
            "set_refresh_interval should use the put_settings API"
        );
    }

    #[test]
    fn test_force_refresh_uses_refresh_api() {
        let source = function_source(opensearch_service_source(), "force_refresh");
        assert!(
            source.contains("IndicesRefreshParts"),
            "force_refresh should use IndicesRefreshParts"
        );
    }

    #[test]
    fn test_full_reindex_artifacts_disables_refresh_during_bulk() {
        let source = function_source(opensearch_service_source(), "full_reindex_artifacts");
        assert!(
            source.contains("set_refresh_interval"),
            "full_reindex_artifacts should disable/restore refresh interval"
        );
        assert!(
            source.contains("\"-1\""),
            "full_reindex_artifacts should disable refresh with -1"
        );
        assert!(
            source.contains("\"1s\""),
            "full_reindex_artifacts should restore refresh to 1s"
        );
    }

    #[test]
    fn test_full_reindex_artifacts_forces_refresh_at_end() {
        let source = function_source(opensearch_service_source(), "full_reindex_artifacts");
        assert!(
            source.contains("force_refresh"),
            "full_reindex_artifacts should force a refresh after bulk indexing"
        );
    }

    #[test]
    fn test_full_reindex_repositories_disables_refresh_during_bulk() {
        let source = function_source(opensearch_service_source(), "full_reindex_repositories");
        assert!(
            source.contains("set_refresh_interval"),
            "full_reindex_repositories should disable/restore refresh interval"
        );
    }

    #[test]
    fn test_full_reindex_repositories_forces_refresh_at_end() {
        let source = function_source(opensearch_service_source(), "full_reindex_repositories");
        assert!(
            source.contains("force_refresh"),
            "full_reindex_repositories should force a refresh after bulk indexing"
        );
    }

    #[test]
    fn test_ensure_index_checks_existence_before_creating() {
        let source = function_source(opensearch_service_source(), "ensure_index");
        assert!(
            source.contains("IndicesExistsParts"),
            "ensure_index should check for index existence before creating"
        );
        assert!(
            source.contains("IndicesCreateParts"),
            "ensure_index should create the index if it does not exist"
        );
    }

    #[test]
    fn test_is_index_empty_uses_count_api() {
        let source = function_source(opensearch_service_source(), "is_index_empty");
        assert!(
            source.contains("CountParts"),
            "is_index_empty should use the count API"
        );
    }

    #[test]
    fn test_is_index_empty_treats_404_as_empty() {
        let source = function_source(opensearch_service_source(), "is_index_empty");
        assert!(
            source.contains("404"),
            "is_index_empty should treat 404 as an empty (nonexistent) index"
        );
    }

    #[test]
    fn test_cluster_health_uses_cluster_health_api() {
        let source = function_source(opensearch_service_source(), "cluster_health");
        assert!(
            source.contains("ClusterHealthParts"),
            "cluster_health should use the cluster health endpoint"
        );
    }

    #[test]
    fn test_cluster_health_defaults_to_red_on_missing_status() {
        let source = function_source(opensearch_service_source(), "cluster_health");
        assert!(
            source.contains("unwrap_or(\"red\")"),
            "cluster_health should default to red if status field is missing"
        );
    }

    // -----------------------------------------------------------------------
    // ArtifactDocument and RepositoryDocument: additional serialization edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifact_document_with_special_characters_in_name() {
        let doc = ArtifactDocument {
            id: "special".to_string(),
            name: "my-artifact@2.0.0-beta.1".to_string(),
            path: "@scope/my-artifact/-/my-artifact-2.0.0-beta.1.tgz".to_string(),
            version: Some("2.0.0-beta.1".to_string()),
            format: "npm".to_string(),
            repository_id: "repo".to_string(),
            repository_key: "npm-local".to_string(),
            repository_name: "NPM Local".to_string(),
            content_type: "application/gzip".to_string(),
            size_bytes: 4096,
            download_count: 0,
            is_public: true,
            created_at: 1700000000,
        };
        let json = serde_json::to_string(&doc).unwrap();
        let roundtripped: ArtifactDocument = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtripped.name, "my-artifact@2.0.0-beta.1");
        assert_eq!(
            roundtripped.path,
            "@scope/my-artifact/-/my-artifact-2.0.0-beta.1.tgz"
        );
    }

    #[test]
    fn test_artifact_document_with_unicode_name() {
        let doc = ArtifactDocument {
            id: "unicode".to_string(),
            name: "bibliothek-deutsch".to_string(),
            path: "de/bibliothek".to_string(),
            version: Some("1.0".to_string()),
            format: "maven".to_string(),
            repository_id: "r".to_string(),
            repository_key: "maven-local".to_string(),
            repository_name: "Maven".to_string(),
            content_type: "application/java-archive".to_string(),
            size_bytes: 1024,
            download_count: 3,
            is_public: false,
            created_at: 0,
        };
        let json = serde_json::to_string(&doc).unwrap();
        let roundtripped: ArtifactDocument = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtripped.name, "bibliothek-deutsch");
    }

    #[test]
    fn test_repository_document_with_long_description() {
        let long_desc = "A".repeat(10000);
        let doc = RepositoryDocument {
            id: "long-desc".to_string(),
            name: "repo".to_string(),
            key: "repo".to_string(),
            description: Some(long_desc.clone()),
            format: "generic".to_string(),
            repo_type: "local".to_string(),
            is_public: true,
            created_at: 0,
        };
        let json = serde_json::to_string(&doc).unwrap();
        let roundtripped: RepositoryDocument = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtripped.description.unwrap().len(), 10000);
    }

    #[test]
    fn test_artifact_document_zero_size_bytes() {
        let doc = ArtifactDocument {
            id: "zero-size".to_string(),
            name: "empty-file".to_string(),
            path: "empty".to_string(),
            version: None,
            format: "generic".to_string(),
            repository_id: "r".to_string(),
            repository_key: "k".to_string(),
            repository_name: "n".to_string(),
            content_type: "text/plain".to_string(),
            size_bytes: 0,
            download_count: 0,
            is_public: true,
            created_at: 0,
        };
        let val = serde_json::to_value(&doc).unwrap();
        assert_eq!(val["size_bytes"], json!(0));
    }

    #[test]
    fn test_artifact_document_max_size_bytes() {
        let doc = ArtifactDocument {
            id: "max-size".to_string(),
            name: "huge".to_string(),
            path: "huge".to_string(),
            version: None,
            format: "generic".to_string(),
            repository_id: "r".to_string(),
            repository_key: "k".to_string(),
            repository_name: "n".to_string(),
            content_type: "application/octet-stream".to_string(),
            size_bytes: i64::MAX,
            download_count: 0,
            is_public: false,
            created_at: 0,
        };
        let val = serde_json::to_value(&doc).unwrap();
        assert_eq!(val["size_bytes"], json!(i64::MAX));
    }

    // -----------------------------------------------------------------------
    // SearchResults: additional tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_results_debug_impl() {
        let results: SearchResults<ArtifactDocument> = SearchResults {
            hits: vec![],
            total_hits: 42,
            processing_time_ms: 7,
            query: "debug-test".to_string(),
        };
        let debug = format!("{:?}", results);
        assert!(debug.contains("42"));
        assert!(debug.contains("debug-test"));
    }

    #[test]
    fn test_search_results_clone_with_hits() {
        let doc = RepositoryDocument {
            id: "clone-test".to_string(),
            name: "test".to_string(),
            key: "test-key".to_string(),
            description: Some("cloned".to_string()),
            format: "npm".to_string(),
            repo_type: "local".to_string(),
            is_public: true,
            created_at: 0,
        };
        let results = SearchResults {
            hits: vec![doc],
            total_hits: 1,
            processing_time_ms: 10,
            query: "clone".to_string(),
        };
        let cloned = results.clone();
        assert_eq!(cloned.hits.len(), 1);
        assert_eq!(cloned.hits[0].id, "clone-test");
        assert_eq!(cloned.total_hits, 1);
        assert_eq!(cloned.processing_time_ms, 10);
    }

    // -----------------------------------------------------------------------
    // configure_indexes source analysis
    // -----------------------------------------------------------------------

    #[test]
    fn test_configure_indexes_creates_both_indexes() {
        let source = function_source(opensearch_service_source(), "configure_indexes");
        // Since #3669 the effective names are the resolved per-instance fields
        // (configured prefix + base constant), not the bare constants.
        assert!(
            source.contains("self.artifacts_index"),
            "configure_indexes should create the artifacts index"
        );
        assert!(
            source.contains("self.repositories_index"),
            "configure_indexes should create the repositories index"
        );
    }

    #[test]
    fn test_configure_indexes_logs_success() {
        let source = function_source(opensearch_service_source(), "configure_indexes");
        assert!(
            source.contains("indexes configured successfully"),
            "configure_indexes should log success"
        );
    }

    // -----------------------------------------------------------------------
    // Misc coverage: HasId doc_id for various IDs
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifact_doc_id_with_uuid_format() {
        let uuid = Uuid::new_v4().to_string();
        let doc = ArtifactDocument {
            id: uuid.clone(),
            name: "n".to_string(),
            path: "p".to_string(),
            version: None,
            format: "generic".to_string(),
            repository_id: "r".to_string(),
            repository_key: "k".to_string(),
            repository_name: "n".to_string(),
            content_type: "a".to_string(),
            size_bytes: 0,
            download_count: 0,
            is_public: false,
            created_at: 0,
        };
        assert_eq!(doc.doc_id(), uuid.as_str());
        assert_eq!(doc.doc_id().len(), 36); // UUID v4 string length
    }

    #[test]
    fn test_repository_doc_id_with_uuid_format() {
        let uuid = Uuid::new_v4().to_string();
        let doc = RepositoryDocument {
            id: uuid.clone(),
            name: "n".to_string(),
            key: "k".to_string(),
            description: None,
            format: "npm".to_string(),
            repo_type: "local".to_string(),
            is_public: false,
            created_at: 0,
        };
        assert_eq!(doc.doc_id(), uuid.as_str());
    }

    // -----------------------------------------------------------------------
    // #3502 — bootstrap reindex observes the scheduler-lease loss token
    // -----------------------------------------------------------------------
    // OpenSearch is not available to unit tests, so these are wiring pins in
    // this module's source-inspection style; the behavioural coverage for the
    // "stop between items on lease loss" mechanism lives in the DB-backed
    // lifecycle/curation twins (lifecycle_service.rs / scheduler_service.rs)
    // and in the deployment-test tier for #3502.

    #[test]
    fn test_full_reindex_threads_the_lease_loss_token_to_both_phases() {
        let source = function_source(opensearch_service_source(), "full_reindex");
        assert!(
            source.contains("full_reindex_artifacts(db, abort)"),
            "full_reindex must pass the lease-loss token to the artifact phase (#3502)"
        );
        assert!(
            source.contains("full_reindex_repositories(db, abort)"),
            "full_reindex must pass the lease-loss token to the repository phase (#3502)"
        );
    }

    #[test]
    fn test_reindex_page_loops_abort_on_lease_loss() {
        for fn_name in ["full_reindex_artifacts", "full_reindex_repositories"] {
            let source = function_source(opensearch_service_source(), fn_name);
            assert!(
                source.contains("abort.is_some_and(|lost| lost.is_cancelled())"),
                "{fn_name} must observe the lease-loss token between batches (#3502)"
            );
            assert!(
                source.contains("singleton lease lost"),
                "{fn_name} must surface the abort as an error, not a clean finish (#3502)"
            );
        }
    }
}
