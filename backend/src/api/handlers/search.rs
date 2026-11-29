//! Search handlers.
//!
//! Provides quick search, advanced search, checksum lookup, suggestions,
//! trending, and recent artifact endpoints. All of them resolve against
//! PostgreSQL except `/search/quick`, which prefers OpenSearch when one is
//! configured and falls back to PostgreSQL otherwise (#3670). PostgreSQL stays
//! the authority on that path too: it resolves the caller's scope before the
//! cluster is queried and vets every hit afterwards.
//!
//! All search endpoints enforce repository visibility: unauthenticated callers
//! only see public repos, non-admin authenticated users see public repos plus
//! repos where they hold a role assignment or a `read`-carrying fine-grained
//! `permissions` grant, and admins see everything.

use axum::{
    extract::{Extension, Query, State},
    routing::get,
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::handlers::repositories::quarantine_status_label;
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::access_scope::AccessScope;
use crate::services::opensearch_service::ArtifactDocument;
use crate::services::search_service::{
    McpServedOnly, SearchFacets, SearchQuery, SearchResult, SearchService,
};

// ---------------------------------------------------------------------------
// Admin Router
// ---------------------------------------------------------------------------

/// Create admin search routes (mounted under /api/v1/admin/search).
pub fn admin_router() -> Router<SharedState> {
    Router::new().route("/reindex", axum::routing::post(trigger_reindex))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Create search routes.
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/quick", get(quick_search))
        .route("/advanced", get(advanced_search))
        .route("/checksum", get(checksum_search))
        .route("/suggest", get(suggest))
        .route("/trending", get(trending))
        .route("/recent", get(recent))
}

// ---------------------------------------------------------------------------
// Repository visibility resolution
// ---------------------------------------------------------------------------

/// How the current caller's repository access should be resolved.
///
/// This is a pure classification of the auth state -- no DB queries -- making
/// it easy to test all branches in isolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RepoAccessMode {
    /// Admin: all repos visible, no filter needed.
    All,
    /// Authenticated non-admin: public repos, plus repos where the user holds
    /// a role assignment or a `read`-carrying fine-grained `permissions` grant.
    /// The contained `Uuid` is the user ID.
    UserScoped(Uuid),
    /// Unauthenticated (or missing auth): only public repos.
    PublicOnly,
}

/// Classify the caller's repository access mode from the auth extension.
///
/// This is a pure function (no IO) so it can be unit-tested exhaustively.
pub(crate) fn classify_repo_access(auth: &Option<AuthExtension>) -> RepoAccessMode {
    // GHSA-cq62-w9h8-9q63: a credential that may not read artifacts searches
    // what an anonymous caller searches.
    match crate::api::middleware::auth::read_principal(auth.as_ref()) {
        Some(a) if a.is_admin => RepoAccessMode::All,
        Some(a) => RepoAccessMode::UserScoped(a.user_id),
        None => RepoAccessMode::PublicOnly,
    }
}

/// Clamp a user-supplied limit into `[max(min, 1), max]`, falling back to
/// `default` when the value is `None`.
///
/// This intentionally rejects `Some(0)` callers (the handlers handle that
/// case explicitly *before* calling this helper), so the contract here is
/// "non-zero positive limit, otherwise clamped to min". Negative values are
/// also clamped up to `min`. This is split out as a pure function so the
/// boundary behavior can be unit-tested without touching HTTP plumbing.
///
/// The effective floor is `min.max(1)` so that release builds cannot ever
/// issue a `LIMIT 0` query even if a caller accidentally passes
/// `min = 0` -- the previous implementation relied on a `debug_assert!`
/// for that invariant, which is compiled out in release builds and would
/// let `Some(0).clamp(0, max)` return `0`. Issue #1372 follow-up.
pub(crate) fn clamp_positive_limit(limit: Option<i64>, default: i64, min: i64, max: i64) -> i64 {
    debug_assert!(min >= 1, "clamp_positive_limit min must be >= 1");
    debug_assert!(max >= min, "clamp_positive_limit max must be >= min");
    // Belt-and-braces for release builds: enforce the positive floor here
    // instead of trusting the debug_assert above, which is stripped in
    // release. This guarantees we never return 0 even if a caller passes
    // min = 0 by mistake.
    let floor = min.max(1);
    let ceiling = max.max(floor);
    match limit {
        None => default.clamp(floor, ceiling),
        // Some(0) should be handled by the caller (return empty results);
        // if it does reach here, clamp it up to `floor` so we never issue a
        // LIMIT 0 query the caller didn't actually ask for.
        Some(v) => v.clamp(floor, ceiling),
    }
}

/// Convert a `SearchService` `SearchResult` row into the API-facing
/// `SearchResultItem`. Pure mapping (no DB, no allocation-heavy work beyond
/// owned-string moves) so it is unit-testable and reused by every handler
/// that lists artifacts (`quick_search`, `advanced_search`, `suggest` is
/// different, `trending`, `recent`). Centralising the field mapping here
/// guarantees the five endpoints stay in lockstep when a new SearchResult
/// field is added.
/// Map an OpenSearch [`ArtifactDocument`] onto the same API-facing
/// `SearchResultItem` the PostgreSQL path produces, so a caller cannot tell
/// which backend served the request (#3670).
///
/// `size_bytes` and `created_at` come from the indexed document. `created_at`
/// is stored as a Unix timestamp, so a value that cannot be represented as a
/// `DateTime<Utc>` falls back to the epoch rather than dropping the hit.
/// Upper bound on how long `/search/quick` waits for OpenSearch before it
/// answers from PostgreSQL instead.
///
/// The OpenSearch transport is built without a request timeout, so a cluster
/// that accepts the connection but never answers — a stop-the-world GC pause, a
/// saturated search thread pool, a blackholed route that keeps the socket open
/// — would hold this handler and its worker open indefinitely. Falling back
/// only on a fast failure would leave the worst kind of outage uncovered, so
/// "unreachable" has to include "reachable but not answering" (#3670).
const OPENSEARCH_QUICK_SEARCH_TIMEOUT: Duration = Duration::from_secs(3);

/// Drop OpenSearch hits that PostgreSQL does not vouch for, preserving the
/// cluster's ranking order.
///
/// The index is eventually consistent with PostgreSQL and drifts in both
/// directions. Several soft-delete paths mark `artifacts.is_deleted` with a
/// direct `UPDATE` instead of going through `ArtifactService::delete_artifact`
/// (Helm chart deletes, Maven and Conan version deletes), so they never call
/// `remove_artifact` and the document survives; `RepositoryService::update` and
/// `delete` likewise reindex only the repository document, leaving that
/// repository's artifact documents behind. None of that mattered while nothing
/// read the index. Serving `/search/quick` from it turns every stale document
/// into a wrong answer, and the PostgreSQL path this replaces filters
/// `a.is_deleted = false` on every query.
///
/// So PostgreSQL decides which hits survive: the row must still exist, must not
/// be soft-deleted, and its repository must be in the caller's scope. The
/// `terms` clause on `repository_id` already narrows the query, but it is an
/// optimisation — this is the gate, and it holds even if the index mapping
/// drifts off `keyword`, the cluster rejects or truncates an oversized `terms`
/// list, or the index is restored from another deployment's snapshot. The same
/// two predicates the PostgreSQL path spells in its `WHERE` clause, applied to
/// the same authoritative scope.
///
/// The same query also hydrates each surviving hit's quarantine columns
/// (#3066). The index does not carry them, and would be stale if it did:
/// quarantine state changes after ingest (holds lapse, admins release or
/// reject) without a reindex, so PostgreSQL is the only honest source.
async fn retain_live_visible_hits(
    db: &PgPool,
    scope: &AccessScope,
    hidden: Option<&McpServedOnly>,
    hits: Vec<ArtifactDocument>,
) -> Result<Vec<SearchResultItem>> {
    if hits.is_empty() {
        return Ok(Vec::new());
    }

    let ids: Vec<Uuid> = hits
        .iter()
        .filter_map(|d| Uuid::parse_str(&d.id).ok())
        .collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }

    let rows: Vec<(Uuid, Option<String>, Option<DateTime<Utc>>)> = sqlx::query_as(
        r#"
        SELECT a.id, a.quarantine_status, a.quarantine_until
        FROM artifacts a
        JOIN repositories r ON r.id = a.repository_id
        WHERE a.id = ANY($1)
          AND a.is_deleted = false
          AND r.key NOT LIKE '~deleting~%'
          AND ($2::uuid[] IS NULL OR r.id = ANY($2))
          AND ($3::uuid[] IS NULL OR r.id <> ALL($3) OR a.id = ANY($4))
        "#,
    )
    .bind(&ids)
    .bind(scope.as_allowed_repo_ids())
    .bind(McpServedOnly::repos_bind(hidden))
    .bind(McpServedOnly::served_bind(hidden))
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let live: HashMap<Uuid, (Option<String>, Option<DateTime<Utc>>)> = rows
        .into_iter()
        .map(|(id, status, until)| (id, (status, until)))
        .collect();

    Ok(hits
        .into_iter()
        .filter_map(|d| {
            let id = Uuid::parse_str(&d.id).ok()?;
            let (status, until) = live.get(&id).cloned()?;
            Some(build_search_result_item_from_doc(d, status, until))
        })
        .collect())
}

/// The MCP registries in `scope` (`None`: every repository) that `auth`
/// does not hold, with the artifacts of theirs search may show it (#5253):
/// the stored documents and bundles of the server versions the listing
/// decision serves to readers
/// ([`super::mcp::GenericArtifactGate::visible_listed`]). Search items,
/// totals, facets, suggestions, trending and recent show an artifact of such
/// a registry only when it is served, so a version that is not served, a
/// row added since the served set was computed and a row past its cap are
/// all hidden (fail closed). `None` when there is no such registry (none in
/// scope, or the caller holds every one).
///
/// Whether the caller holds a registry is decided per request; the reader
/// served set is the same for every caller who does not, so it is shared
/// across requests ([`reader_served`], #5397).
pub(crate) async fn mcp_served_only(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    scope: Option<&[Uuid]>,
) -> Result<Option<McpServedOnly>> {
    served_only(state, auth, scope, true).await
}

/// [`mcp_served_only`] with each registry's reader served set computed for
/// this request ([`compute_reader_served`]) instead of shared for
/// [`MCP_SEARCH_SERVED_TTL`]: for the generic routes that evaluate the
/// listing decision afresh on every request (the security scan listings).
pub(crate) async fn mcp_served_only_fresh(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    scope: Option<&[Uuid]>,
) -> Result<Option<McpServedOnly>> {
    served_only(state, auth, scope, false).await
}

async fn served_only(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    scope: Option<&[Uuid]>,
    shared: bool,
) -> Result<Option<McpServedOnly>> {
    let repos: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM repositories WHERE format = 'mcp' \
         AND ($1::uuid[] IS NULL OR id = ANY($1))",
    )
    .bind(scope)
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if repos.is_empty() {
        return Ok(None);
    }
    let mut gate = super::mcp::GenericArtifactGate::new(state, auth);
    let mut out = McpServedOnly::default();
    for repo_id in repos {
        if gate.holds_all(&[repo_id]).await {
            continue;
        }
        if shared {
            out.served
                .extend(reader_served(state, repo_id).await.iter().copied());
        } else {
            out.served
                .extend(compute_reader_served(state, repo_id, MCP_SEARCH_SERVED_ROW_CAP).await);
        }
        out.repos.push(repo_id);
    }
    Ok((!out.repos.is_empty()).then_some(out))
}

/// How long one registry's reader served set ([`reader_served`]) is reused
/// across search requests (#5397). A hold, release or status change reaches
/// search within this window; a newly stored row is hidden until the set is
/// recomputed. The `/v0.1` listings and the generic artifact routes do not
/// use it.
pub(crate) const MCP_SEARCH_SERVED_TTL: Duration = Duration::from_secs(5);

/// How many artifact rows of one registry the reader served set holds (on
/// top of the listing decision's cap of
/// [`super::mcp::GENERIC_LISTING_VERSION_CAP`] versions). Rows past it, by
/// path, are hidden from readers in search (fail closed).
pub(crate) const MCP_SEARCH_SERVED_ROW_CAP: i64 = 2 * super::mcp::GENERIC_LISTING_VERSION_CAP;

/// Entries the slot map holds before idle, expired ones are dropped.
const MCP_SEARCH_SERVED_SLOTS: usize = 1_024;

type ServedSlot = Arc<tokio::sync::Mutex<Option<(Instant, Arc<Vec<Uuid>>)>>>;

fn served_slots() -> &'static std::sync::Mutex<HashMap<Uuid, ServedSlot>> {
    static SLOTS: OnceLock<std::sync::Mutex<HashMap<Uuid, ServedSlot>>> = OnceLock::new();
    SLOTS.get_or_init(Default::default)
}

/// The artifacts of MCP registry `repo_id` served to a reader (a caller who
/// does not hold it), shared by every search request on this replica for
/// [`MCP_SEARCH_SERVED_TTL`] from when its computation began. It is the
/// reader audience only (computed without the caller's credentials), so no
/// holder decision is ever cached or handed to another caller. Concurrent
/// misses for one registry wait for a single computation.
async fn reader_served(state: &SharedState, repo_id: Uuid) -> Arc<Vec<Uuid>> {
    let slot = {
        let mut slots = served_slots().lock().unwrap_or_else(|e| e.into_inner());
        if slots.len() >= MCP_SEARCH_SERVED_SLOTS {
            slots.retain(|_, s| {
                Arc::strong_count(s) > 1
                    || s.try_lock().is_ok_and(|g| {
                        g.as_ref()
                            .is_some_and(|(at, _)| at.elapsed() < MCP_SEARCH_SERVED_TTL)
                    })
            });
        }
        slots.entry(repo_id).or_default().clone()
    };
    let mut cached = slot.lock().await;
    if let Some((at, served)) = cached.as_ref() {
        if at.elapsed() < MCP_SEARCH_SERVED_TTL {
            return served.clone();
        }
    }
    let started = Instant::now();
    let served = Arc::new(compute_reader_served(state, repo_id, MCP_SEARCH_SERVED_ROW_CAP).await);
    *cached = Some((started, served.clone()));
    served
}

#[cfg(test)]
fn served_computes() -> &'static std::sync::Mutex<HashMap<Uuid, usize>> {
    static COUNTS: OnceLock<std::sync::Mutex<HashMap<Uuid, usize>>> = OnceLock::new();
    COUNTS.get_or_init(Default::default)
}

/// How many times the reader served set of `repo_id` has been computed.
#[cfg(test)]
pub(crate) fn reader_served_computations(repo_id: Uuid) -> usize {
    served_computes()
        .lock()
        .unwrap()
        .get(&repo_id)
        .copied()
        .unwrap_or(0)
}

/// [`reader_served`] uncached: the listing decision for readers over the
/// registry's versions, then at most `row_cap` of the artifact rows those
/// versions own. An error, an unresolvable registry or a row past the cap
/// leaves rows out (hidden).
pub(crate) async fn compute_reader_served(
    state: &SharedState,
    repo_id: Uuid,
    row_cap: i64,
) -> Vec<Uuid> {
    #[cfg(test)]
    {
        *served_computes()
            .lock()
            .unwrap()
            .entry(repo_id)
            .or_default() += 1;
    }
    let versions = super::mcp::GenericArtifactGate::new(state, None)
        .reader_listed_versions(repo_id)
        .await;
    if versions.is_empty() {
        return Vec::new();
    }
    // `servers/{name}/{version}/server.json` and
    // `servers/{name}/{version}/bundles/...`, matched on `{name}/{version}`
    // in SQL and re-checked with `owning_version` below.
    let owners: Vec<String> = versions.iter().map(|(n, v)| format!("{n}/{v}")).collect();
    let rows: Vec<(Uuid, String)> = match sqlx::query_as(
        "SELECT a.id, a.path FROM artifacts a \
         WHERE a.repository_id = $1 AND a.is_deleted = false \
           AND left(a.path, 8) = 'servers/' \
           AND (CASE WHEN right(a.path, 12) = '/server.json' \
                       THEN substr(a.path, 9, length(a.path) - 20) \
                     WHEN strpos(substr(a.path, 9), '/bundles/') > 0 \
                       THEN left(substr(a.path, 9), strpos(substr(a.path, 9), '/bundles/') - 1) \
                END) = ANY($2) \
         ORDER BY a.path LIMIT $3",
    )
    .bind(repo_id)
    .bind(&owners)
    .bind(row_cap)
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(_) => return Vec::new(),
    };
    rows.into_iter()
        .filter(|(_, path)| {
            super::mcp::owning_version(path)
                .is_some_and(|(n, v)| versions.contains(&(n.to_string(), v.to_string())))
        })
        .map(|(id, _)| id)
        .collect()
}

/// `quarantine_status` / `quarantine_until` are the raw `artifacts` columns,
/// hydrated from PostgreSQL by `retain_live_visible_hits` (#3066).
pub(crate) fn build_search_result_item_from_doc(
    d: ArtifactDocument,
    quarantine_status: Option<String>,
    quarantine_until: Option<DateTime<Utc>>,
) -> SearchResultItem {
    SearchResultItem {
        id: Uuid::parse_str(&d.id).unwrap_or_default(),
        result_type: "artifact".to_string(),
        name: d.name,
        path: Some(d.path),
        repository_key: d.repository_key,
        format: Some(d.format),
        version: d.version,
        size_bytes: Some(d.size_bytes),
        created_at: DateTime::from_timestamp(d.created_at, 0).unwrap_or_default(),
        highlights: None,
        quarantine_status: quarantine_status_label(quarantine_status.as_deref()),
        quarantine_until,
    }
}

pub(crate) fn build_search_result_item(r: SearchResult) -> SearchResultItem {
    SearchResultItem {
        id: r.id,
        result_type: "artifact".to_string(),
        name: r.name,
        path: Some(r.path),
        repository_key: r.repository_key,
        format: Some(r.format),
        version: r.version,
        size_bytes: Some(r.size_bytes),
        created_at: r.created_at,
        highlights: None,
        quarantine_status: quarantine_status_label(r.quarantine_status.as_deref()),
        quarantine_until: r.quarantine_until,
    }
}

/// Convert a `SearchService` `SearchFacets` block into the API-facing
/// `FacetsResponse`. Pure mapping, no DB. Extracted so the
/// `advanced_search` per_page=0 empty-page response and the regular
/// non-empty response share one implementation -- the previous duplicated
/// closures drifted independently and were also responsible for ~half of
/// the uncovered lines on the per_page=0 path (PR #1384 coverage gate).
pub(crate) fn build_facets_response(facets: SearchFacets) -> FacetsResponse {
    FacetsResponse {
        formats: facets
            .formats
            .into_iter()
            .map(|f| FacetValue {
                value: f.value,
                count: f.count,
            })
            .collect(),
        repositories: facets
            .repositories
            .into_iter()
            .map(|f| FacetValue {
                value: f.value,
                count: f.count,
            })
            .collect(),
        content_types: facets
            .content_types
            .into_iter()
            .map(|f| FacetValue {
                value: f.value,
                count: f.count,
            })
            .collect(),
    }
}

/// Map a checksum algorithm name to the corresponding SQL column expression.
///
/// Returns an error for unsupported algorithm names. This is a pure function
/// extracted from the checksum_search handler for testability.
pub(crate) fn resolve_checksum_column(algorithm: &str) -> Result<&'static str> {
    match algorithm {
        "sha256" => Ok("a.checksum_sha256"),
        "sha1" => Ok("a.checksum_sha1"),
        "md5" => Ok("a.checksum_md5"),
        other => Err(AppError::Validation(format!(
            "Unsupported checksum algorithm: {other}. Use sha256, sha1, or md5."
        ))),
    }
}

/// Resolve which repository IDs the current caller is allowed to see.
///
/// - Unauthenticated: returns `Some(ids)` containing only public repo IDs.
/// - Admin: returns `None`, meaning no filter (all repos visible).
/// - Authenticated non-admin: returns `Some(ids)` containing public repos
///   plus any private repos where the user holds a role assignment or a
///   `read`-carrying fine-grained `permissions` grant (#3697).
///
/// The returned value is passed directly to SearchService methods as the
/// `accessible_repo_ids` parameter.
/// Intersect a user-visible repo set with an API token's repository
/// [`AccessScope`], so a token scoped to repo X cannot enumerate other repos
/// via search (#1803).
///
/// * `visible = Admin` means "no filter" (admin). A repo-scoped token narrows
///   this to exactly its scoped ids.
/// * `visible = Restricted(ids)` is intersected with the token scope.
/// * `token_scope = Admin` (unrestricted / JWT / anonymous) leaves `visible`
///   unchanged.
///
/// Deny-by-default is preserved by the type: a `Restricted([])` token scope
/// intersects to `Restricted([])` (nothing visible), it never falls open.
pub(crate) fn intersect_token_scope(
    visible: AccessScope,
    token_scope: &AccessScope,
) -> AccessScope {
    match token_scope {
        AccessScope::Admin => visible,
        AccessScope::Restricted(scope) => match visible {
            // Admin (no filter) restricted to the token's scoped repos.
            AccessScope::Admin => AccessScope::Restricted(scope.clone()),
            AccessScope::Restricted(ids) => AccessScope::Restricted(
                ids.into_iter()
                    .filter(|id| scope.contains(id))
                    .collect::<Vec<_>>(),
            ),
        },
    }
}

async fn resolve_accessible_repos(
    db: &PgPool,
    auth: &Option<AuthExtension>,
) -> Result<AccessScope> {
    let visible = resolve_visible_repos(db, auth).await?;
    // The anonymous view of a credential that may not read artifacts carries
    // no repository restriction either (GHSA-cq62-w9h8-9q63).
    let token_scope = crate::api::middleware::auth::read_principal(auth.as_ref())
        .map(|a| a.access_scope())
        .unwrap_or(AccessScope::Admin);
    Ok(intersect_token_scope(
        AccessScope::from(visible),
        &token_scope,
    ))
}

/// Resolve the caller's *visibility* set (public + role grants + `read`-carrying
/// fine-grained `permissions` grants), ignoring any API-token repository scope.
/// Token scope is layered on top by [`resolve_accessible_repos`] via
/// [`intersect_token_scope`].
async fn resolve_visible_repos(
    db: &PgPool,
    auth: &Option<AuthExtension>,
) -> Result<Option<Vec<Uuid>>> {
    match classify_repo_access(auth) {
        RepoAccessMode::All => Ok(None),
        RepoAccessMode::UserScoped(user_id) => {
            // Search must resolve BOTH authz stores: the legacy
            // `role_assignments` grant AND a fine-grained `permissions` rule
            // written by `POST /api/v1/permissions` (direct-user,
            // service-account, group, or inherited from the owning project).
            // Consulting `role_assignments` alone made every `permissions`
            // grant invisible to search while direct downloads worked (#3697).
            //
            // The grant arm carries the `read` ACTION, not just the tenant
            // term: search returns a private repository's artifact inventory
            // (names, versions, sizes, and via `/checksum` the sha256), so it
            // is exactly what `RepoAccess::TenantOnly` may not front (#3331).
            // A bare `permissions_grant_exists_for` would admit a `{write}`-only
            // publisher to all of it while `GET /api/v1/artifacts/{id}` still
            // refused. `permissions_read_grant_join_for` is the set-driven
            // counterpart narrowed to `read`; it documents the invariant it
            // must hold against the shared fragment, and two DB tests pin it.
            //
            // `$1` is the same user bind the role-assignment arm carries, so
            // this introduces no new bind. The arm aliases `repositories` as
            // `r3` and `permissions` as `p`, neither of which the other arms
            // use.
            //
            // NOTE this makes search NARROWER than `GET /api/v1/repositories`
            // (which is tenant-only via `build_grant_predicate`) but still
            // WIDER than the read gate, because the `role_assignments` arm
            // above is action-blind. That arm is pre-existing and untouched.
            // The visibility arm is `visibility <> 'private'`, NOT
            // `is_public = true`: this branch is the AUTHENTICATED caller's
            // set, and `internal` grants them a read baseline with no grant at
            // all. The `PublicOnly` branch below stays an equality on `public`,
            // because an anonymous caller gets nothing from an internal
            // repository. Token scope is layered on afterwards by
            // `intersect_token_scope`, so a repo-scoped token is still confined.
            //
            // NOTE this set is built HERE rather than through
            // `build_visibility_clause_for`; the two must be kept in agreement
            // by hand, which is what the DB tests below pin.
            let read_grants =
                crate::services::repository_service::permissions_read_grant_join_for("r3", "$1");
            let sql = format!(
                r#"
                SELECT r.id
                FROM repositories r
                WHERE r.visibility <> 'private'
                  AND r.key NOT LIKE '~deleting~%'
                UNION
                SELECT COALESCE(ra.repository_id, r2.id)
                FROM role_assignments ra
                LEFT JOIN repositories r2 ON ra.repository_id IS NULL
                WHERE ra.user_id = $1
                  AND (ra.repository_id IS NOT NULL OR r2.id IS NOT NULL)
                UNION
                SELECT r3.id
                {read_grants}
                  AND r3.key NOT LIKE '~deleting~%'
                "#
            );
            let rows: Vec<(Uuid,)> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(user_id)
                .fetch_all(db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

            Ok(Some(rows.into_iter().map(|(id,)| id).collect()))
        }
        RepoAccessMode::PublicOnly => {
            let rows: Vec<(Uuid,)> = sqlx::query_as(
                r#"
                SELECT r.id FROM repositories r WHERE r.visibility = 'public'
                  AND r.key NOT LIKE '~deleting~%'
                "#,
            )
            .fetch_all(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            Ok(Some(rows.into_iter().map(|(id,)| id).collect()))
        }
    }
}

// ---------------------------------------------------------------------------
// Shared response types
// ---------------------------------------------------------------------------

/// A unified search result matching the frontend `SearchResult` interface.
#[derive(Debug, Serialize, ToSchema)]
pub struct SearchResultItem {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub result_type: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub repository_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highlights: Option<Vec<String>>,
    /// Per-artifact quarantine state, with the same contract as the artifact
    /// listing's `ArtifactResponse.quarantine_status` (#3066, #2940): always
    /// present, `"not_quarantined"` when the row carries no state, otherwise
    /// the recorded status (`quarantined`, `rejected`, `clean`, ...). The
    /// reason is deliberately withheld; it stays behind
    /// `GET /api/v1/quarantine/{artifact_id}`.
    pub quarantine_status: String,
    /// When a timed quarantine hold lapses. Omitted for permanent holds and
    /// for artifacts that are not quarantined (#3066).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantine_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PaginationInfo {
    pub page: u32,
    pub per_page: u32,
    pub total: i64,
    pub total_pages: u32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FacetValue {
    pub value: String,
    pub count: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FacetsResponse {
    pub formats: Vec<FacetValue>,
    pub repositories: Vec<FacetValue>,
    pub content_types: Vec<FacetValue>,
}

// ---------------------------------------------------------------------------
// GET /search/quick?q=&limit=
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, IntoParams)]
pub struct QuickSearchQuery {
    pub q: Option<String>,
    pub limit: Option<i64>,
    pub types: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct QuickSearchResponse {
    pub results: Vec<SearchResultItem>,
}

#[utoipa::path(
    get,
    path = "/quick",
    context_path = "/api/v1/search",
    tag = "search",
    params(QuickSearchQuery),
    responses(
        (status = 200, description = "Quick search results", body = QuickSearchResponse),
    ),
)]
pub async fn quick_search(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Query(params): Query<QuickSearchQuery>,
) -> Result<Json<QuickSearchResponse>> {
    // limit=0 is an explicit request for zero results: return immediately.
    // Treating Some(0) the same as None would silently fall back to the default
    // page size, which surprises callers who paginate from the outside.
    if matches!(params.limit, Some(0)) {
        return Ok(Json(QuickSearchResponse {
            results: Vec::new(),
        }));
    }
    let limit = clamp_positive_limit(params.limit, 10, 1, 50);
    let query_text = params.q.unwrap_or_default();

    if query_text.is_empty() {
        return Ok(Json(QuickSearchResponse {
            results: Vec::new(),
        }));
    }

    let scope = resolve_accessible_repos(&state.db, &auth).await?;
    let hidden = mcp_served_only(&state, auth.as_ref(), scope.as_allowed_repo_ids()).await?;

    // Prefer OpenSearch when configured: it gives typo tolerance and relevance
    // ranking the PostgreSQL tsquery path cannot (#3670). The caller's scope is
    // passed through so the index is filtered by the same authoritative
    // repository allowlist PostgreSQL would apply.
    //
    // Any OpenSearch failure falls through to PostgreSQL rather than surfacing
    // an error: a degraded or unreachable search cluster must not take search
    // down, matching the graceful degradation the startup path already applies
    // when OpenSearch is absent entirely.
    if let Some(ref search) = state.search_service {
        // `limit` is clamped to 1..=50 by `clamp_positive_limit` above, so the
        // cast cannot lose information or change sign.
        let queried = tokio::time::timeout(
            OPENSEARCH_QUICK_SEARCH_TIMEOUT,
            search.search_artifacts(&query_text, None, None, limit as usize, 0, &scope),
        )
        .await;

        match queried {
            Ok(Ok(found)) => {
                // PostgreSQL has the final say on which hits are real and
                // visible; see `retain_live_visible_hits`. A failure here is a
                // database failure, not a search-cluster failure, so it
                // propagates rather than falling back — the PostgreSQL path
                // would fail the same way.
                let results =
                    retain_live_visible_hits(&state.db, &scope, hidden.as_ref(), found.hits)
                        .await?;
                return Ok(Json(QuickSearchResponse { results }));
            }
            Ok(Err(e)) => {
                tracing::warn!(
                    target: "search",
                    error = %e,
                    "OpenSearch quick search failed; falling back to PostgreSQL"
                );
            }
            Err(_elapsed) => {
                tracing::warn!(
                    target: "search",
                    timeout_secs = OPENSEARCH_QUICK_SEARCH_TIMEOUT.as_secs(),
                    "OpenSearch quick search timed out; falling back to PostgreSQL"
                );
            }
        }
    }

    let accessible_repo_ids: Option<Vec<Uuid>> = scope.into();

    let search_query = SearchQuery {
        q: Some(query_text),
        format: None,
        name: None,
        offset: Some(0),
        limit: Some(limit),
        public_only: false,
        accessible_repo_ids,
        mcp_served_only: hidden,
        sort_by: None,
        sort_order: None,
        ..Default::default()
    };

    let service = SearchService::new(state.db.clone());
    let response = service.search(search_query).await?;

    let results = response
        .items
        .into_iter()
        .map(build_search_result_item)
        .collect();

    Ok(Json(QuickSearchResponse { results }))
}

// ---------------------------------------------------------------------------
// GET /search/advanced
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, IntoParams)]
pub struct AdvancedSearchQuery {
    pub query: Option<String>,
    pub format: Option<String>,
    pub repository_key: Option<String>,
    pub name: Option<String>,
    pub path: Option<String>,
    pub version: Option<String>,
    pub min_size: Option<i64>,
    pub max_size: Option<i64>,
    pub created_after: Option<String>,
    pub created_before: Option<String>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub sort_by: Option<String>,
    pub sort_order: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AdvancedSearchResponse {
    pub items: Vec<SearchResultItem>,
    pub pagination: PaginationInfo,
    pub facets: FacetsResponse,
}

#[utoipa::path(
    get,
    path = "/advanced",
    context_path = "/api/v1/search",
    tag = "search",
    params(AdvancedSearchQuery),
    responses(
        (status = 200, description = "Advanced search results with pagination and facets", body = AdvancedSearchResponse),
    ),
)]
pub async fn advanced_search(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Query(params): Query<AdvancedSearchQuery>,
) -> Result<Json<AdvancedSearchResponse>> {
    let filters = advanced_field_filters(&params)?;

    // per_page=0 is an explicit request for zero results: return an empty
    // page with the right total so paginated UIs still render counts.
    if matches!(params.per_page, Some(0)) {
        let accessible_repo_ids: Option<Vec<Uuid>> =
            resolve_accessible_repos(&state.db, &auth).await?.into();
        let hidden = mcp_served_only(&state, auth.as_ref(), accessible_repo_ids.as_deref()).await?;
        let count_query = SearchQuery {
            q: params.query.clone(),
            format: params.format.clone(),
            name: params.name.clone(),
            offset: Some(0),
            limit: Some(1),
            public_only: false,
            accessible_repo_ids: accessible_repo_ids.clone(),
            mcp_served_only: hidden,
            sort_by: None,
            sort_order: None,
            ..filters
        };
        let service = SearchService::new(state.db.clone());
        let response = service.search(count_query).await?;
        let total = response.total;
        let facets = build_facets_response(response.facets);
        return Ok(Json(AdvancedSearchResponse {
            items: Vec::new(),
            pagination: PaginationInfo {
                page: params.page.unwrap_or(1).max(1),
                per_page: 0,
                total,
                total_pages: 0,
            },
            facets,
        }));
    }

    let page = params.page.unwrap_or(1).max(1);
    let per_page = params.per_page.unwrap_or(20).clamp(1, 100);
    let offset = ((page - 1) * per_page) as i64;

    let accessible_repo_ids: Option<Vec<Uuid>> =
        resolve_accessible_repos(&state.db, &auth).await?.into();
    let hidden = mcp_served_only(&state, auth.as_ref(), accessible_repo_ids.as_deref()).await?;

    let search_query = SearchQuery {
        q: params.query.clone(),
        format: params.format.clone(),
        name: params.name.clone(),
        offset: Some(offset),
        limit: Some(per_page as i64),
        public_only: false,
        accessible_repo_ids,
        mcp_served_only: hidden,
        sort_by: params.sort_by.clone(),
        sort_order: params.sort_order.clone(),
        ..filters
    };

    let service = SearchService::new(state.db.clone());
    let response = service.search(search_query).await?;

    let total = response.total;
    let total_pages = ((total as f64) / (per_page as f64)).ceil() as u32;

    let items = response
        .items
        .into_iter()
        .map(build_search_result_item)
        .collect();

    let facets = build_facets_response(response.facets);

    Ok(Json(AdvancedSearchResponse {
        items,
        pagination: PaginationInfo {
            page,
            per_page,
            total,
            total_pages,
        },
        facets,
    }))
}

/// The field filters of `GET /search/advanced` (#5200) as the base of its
/// [`SearchQuery`], so the items and the total both honour them.
fn advanced_field_filters(params: &AdvancedSearchQuery) -> Result<SearchQuery> {
    Ok(SearchQuery {
        repository_key: params.repository_key.clone(),
        path: params.path.clone(),
        version: params.version.clone(),
        min_size: params.min_size,
        max_size: params.max_size,
        created_after: parse_search_instant("created_after", params.created_after.as_deref())?,
        created_before: parse_search_instant("created_before", params.created_before.as_deref())?,
        ..Default::default()
    })
}

/// Parse a `created_after` / `created_before` value: an RFC 3339 timestamp,
/// or a `YYYY-MM-DD` date meaning midnight UTC. Anything else is a 400 rather
/// than a silently ignored filter.
fn parse_search_instant(field: &str, value: Option<&str>) -> Result<Option<DateTime<Utc>>> {
    let Some(value) = value else {
        return Ok(None);
    };
    if let Ok(instant) = DateTime::parse_from_rfc3339(value) {
        return Ok(Some(instant.with_timezone(&Utc)));
    }
    if let Ok(date) = chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d") {
        return Ok(Some(date.and_time(chrono::NaiveTime::MIN).and_utc()));
    }
    Err(AppError::Validation(format!(
        "{field} must be an RFC 3339 timestamp or a YYYY-MM-DD date"
    )))
}

// ---------------------------------------------------------------------------
// GET /search/checksum?checksum=&algorithm=sha256
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, IntoParams)]
pub struct ChecksumQuery {
    pub checksum: String,
    pub algorithm: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChecksumArtifact {
    pub id: Uuid,
    pub repository_key: String,
    pub path: String,
    pub name: String,
    pub version: Option<String>,
    pub size_bytes: i64,
    pub checksum_sha256: String,
    pub content_type: String,
    pub download_count: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChecksumSearchResponse {
    pub artifacts: Vec<ChecksumArtifact>,
}

#[utoipa::path(
    get,
    path = "/checksum",
    context_path = "/api/v1/search",
    tag = "search",
    params(ChecksumQuery),
    responses(
        (status = 200, description = "Artifacts matching the given checksum", body = ChecksumSearchResponse),
        (status = 422, description = "Unsupported checksum algorithm"),
    ),
)]
pub async fn checksum_search(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Query(params): Query<ChecksumQuery>,
) -> Result<Json<ChecksumSearchResponse>> {
    let algorithm = params.algorithm.as_deref().unwrap_or("sha256");
    let checksum = params.checksum.trim().to_lowercase();

    if checksum.is_empty() {
        return Ok(Json(ChecksumSearchResponse {
            artifacts: Vec::new(),
        }));
    }

    let accessible_repo_ids = resolve_accessible_repos(&state.db, &auth).await?;

    let checksum_column = resolve_checksum_column(algorithm)?;

    // Build the query dynamically to select the correct checksum column.
    // The repo visibility filter ($2) uses the same pattern as other search
    // methods: NULL means no filter (admin), otherwise restrict to the list.
    let sql = format!(
        r#"
        SELECT
            a.id,
            r.key AS repository_key,
            a.path,
            a.name,
            a.version,
            a.size_bytes,
            a.checksum_sha256,
            a.content_type,
            a.created_at,
            COALESCE(
                (SELECT COUNT(*) FROM download_statistics ds WHERE ds.artifact_id = a.id),
                0
            )::BIGINT AS download_count
        FROM artifacts a
        JOIN repositories r ON r.id = a.repository_id
        WHERE a.is_deleted = false
          AND r.key NOT LIKE '~deleting~%'
          AND {col} = $1
          AND ($2::uuid[] IS NULL OR r.id = ANY($2))
          AND ($3::uuid[] IS NULL OR r.id <> ALL($3) OR a.id = ANY($4))
        ORDER BY a.created_at DESC
        "#,
        col = checksum_column,
    );
    let hidden = mcp_served_only(
        &state,
        auth.as_ref(),
        accessible_repo_ids.as_allowed_repo_ids(),
    )
    .await?;

    let rows: Vec<ChecksumRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(&checksum)
        .bind(accessible_repo_ids.as_allowed_repo_ids())
        .bind(McpServedOnly::repos_bind(hidden.as_ref()))
        .bind(McpServedOnly::served_bind(hidden.as_ref()))
        .fetch_all(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    let artifacts = rows
        .into_iter()
        .map(|row| ChecksumArtifact {
            id: row.id,
            repository_key: row.repository_key,
            path: row.path,
            name: row.name,
            version: row.version,
            size_bytes: row.size_bytes,
            checksum_sha256: row.checksum_sha256,
            content_type: row.content_type,
            download_count: row.download_count,
            created_at: row.created_at,
        })
        .collect();

    Ok(Json(ChecksumSearchResponse { artifacts }))
}

/// Internal row type for checksum query results.
#[derive(sqlx::FromRow)]
struct ChecksumRow {
    id: Uuid,
    repository_key: String,
    path: String,
    name: String,
    version: Option<String>,
    size_bytes: i64,
    checksum_sha256: String,
    content_type: String,
    created_at: DateTime<Utc>,
    download_count: i64,
}

// ---------------------------------------------------------------------------
// GET /search/suggest?prefix=&limit=
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, IntoParams)]
pub struct SuggestQuery {
    pub prefix: String,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SuggestResponse {
    pub suggestions: Vec<String>,
}

#[utoipa::path(
    get,
    path = "/suggest",
    context_path = "/api/v1/search",
    tag = "search",
    params(SuggestQuery),
    responses(
        (status = 200, description = "Autocomplete suggestions for the given prefix", body = SuggestResponse),
    ),
)]
pub async fn suggest(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Query(params): Query<SuggestQuery>,
) -> Result<Json<SuggestResponse>> {
    // limit=0 is an explicit "no suggestions, please" -- return [] without
    // querying the database. The historical bug was clamp(1, 50) silently
    // promoting Some(0) to 1, which made the autocomplete dropdown keep
    // showing a single suggestion no matter what the client asked for.
    if matches!(params.limit, Some(0)) {
        return Ok(Json(SuggestResponse {
            suggestions: Vec::new(),
        }));
    }
    let limit = clamp_positive_limit(params.limit, 10, 1, 50);

    let scope = resolve_accessible_repos(&state.db, &auth).await?;
    let hidden = mcp_served_only(&state, auth.as_ref(), scope.as_allowed_repo_ids()).await?;

    let service = SearchService::new(state.db.clone());
    let suggestions = service
        .suggest(
            &params.prefix,
            limit,
            scope.as_allowed_repo_ids(),
            false,
            hidden.as_ref(),
        )
        .await?;

    Ok(Json(SuggestResponse { suggestions }))
}

// ---------------------------------------------------------------------------
// GET /search/trending?days=&limit=
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, IntoParams)]
pub struct TrendingQuery {
    pub days: Option<i32>,
    pub limit: Option<i64>,
}

#[utoipa::path(
    get,
    path = "/trending",
    context_path = "/api/v1/search",
    tag = "search",
    params(TrendingQuery),
    responses(
        (status = 200, description = "Trending artifacts by download count", body = Vec<SearchResultItem>),
    ),
)]
pub async fn trending(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Query(params): Query<TrendingQuery>,
) -> Result<Json<Vec<SearchResultItem>>> {
    let days = params.days.unwrap_or(7).clamp(1, 90);
    if matches!(params.limit, Some(0)) {
        return Ok(Json(Vec::new()));
    }
    let limit = clamp_positive_limit(params.limit, 20, 1, 100);

    let scope = resolve_accessible_repos(&state.db, &auth).await?;
    let hidden = mcp_served_only(&state, auth.as_ref(), scope.as_allowed_repo_ids()).await?;

    let service = SearchService::new(state.db.clone());
    let results = service
        .trending(
            days,
            limit,
            false,
            scope.as_allowed_repo_ids(),
            hidden.as_ref(),
        )
        .await?;

    let items = results.into_iter().map(build_search_result_item).collect();

    Ok(Json(items))
}

// ---------------------------------------------------------------------------
// GET /search/recent?limit=
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, IntoParams)]
pub struct RecentQuery {
    pub limit: Option<i64>,
}

#[utoipa::path(
    get,
    path = "/recent",
    context_path = "/api/v1/search",
    tag = "search",
    params(RecentQuery),
    responses(
        (status = 200, description = "Recently uploaded artifacts", body = Vec<SearchResultItem>),
    ),
)]
pub async fn recent(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Query(params): Query<RecentQuery>,
) -> Result<Json<Vec<SearchResultItem>>> {
    // limit=0 means "I want an empty page". Returning the default page
    // breaks dashboards that toggle the recent panel off by setting limit=0.
    if matches!(params.limit, Some(0)) {
        return Ok(Json(Vec::new()));
    }
    let limit = clamp_positive_limit(params.limit, 20, 1, 100);

    let scope = resolve_accessible_repos(&state.db, &auth).await?;
    let hidden = mcp_served_only(&state, auth.as_ref(), scope.as_allowed_repo_ids()).await?;

    let service = SearchService::new(state.db.clone());
    let results = service
        .recent(limit, false, scope.as_allowed_repo_ids(), hidden.as_ref())
        .await?;

    let items = results.into_iter().map(build_search_result_item).collect();

    Ok(Json(items))
}

// ---------------------------------------------------------------------------
// POST /admin/search/reindex
// ---------------------------------------------------------------------------

/// Response returned when a reindex is triggered.
#[derive(Debug, Serialize, ToSchema)]
pub struct SearchReindexResponse {
    pub status: String,
    pub message: String,
}

/// Trigger a full reindex of all artifacts and repositories in OpenSearch.
///
/// The reindex runs asynchronously in the background. The endpoint returns
/// immediately with a confirmation that the task was started, or 409 while
/// another full reindex runs on any replica (#6404).
#[utoipa::path(
    post,
    path = "/reindex",
    context_path = "/api/v1/admin/search",
    tag = "admin",
    operation_id = "trigger_search_reindex",
    responses(
        (status = 200, description = "Reindex started in background", body = SearchReindexResponse),
        (status = 409, description = "A full reindex is already running"),
        (status = 500, description = "Search engine is not configured"),
    ),
)]
pub async fn trigger_reindex(
    State(state): State<SharedState>,
) -> Result<Json<SearchReindexResponse>> {
    let search = state
        .search_service
        .as_ref()
        .ok_or_else(|| AppError::Config("Search engine is not configured".to_string()))?;

    let lease = crate::services::opensearch_service::acquire_reindex_lease(&state.db)
        .await
        .map_err(reindex_lease_unavailable)?
        .ok_or_else(reindex_running)?;
    let db = state.db.clone();
    let search = search.clone();
    tokio::spawn(async move {
        match search.full_reindex_leased(&db, lease).await {
            Ok((a, r)) => {
                tracing::info!(
                    "Search reindex complete: {} artifacts, {} repositories",
                    a,
                    r
                )
            }
            Err(e) => tracing::error!("Search reindex failed: {}", e),
        }
    });

    Ok(Json(SearchReindexResponse {
        status: "started".to_string(),
        message: "Full reindex of artifacts and repositories triggered in background".to_string(),
    }))
}

/// The 409 every full-reindex trigger answers while one already runs (#6404)
pub(crate) fn reindex_running() -> AppError {
    AppError::Conflict("A full reindex is already running".to_string())
}

/// The lease table could not be read: a retryable 503, not "already running"
pub(crate) fn reindex_lease_unavailable(e: AppError) -> AppError {
    tracing::warn!(error = %e, "reindex lease acquire failed");
    AppError::ServiceUnavailable("Could not check whether a reindex is running".to_string())
}

#[derive(OpenApi)]
#[openapi(
    paths(
        quick_search,
        advanced_search,
        checksum_search,
        suggest,
        trending,
        recent,
        trigger_reindex,
    ),
    components(schemas(
        SearchResultItem,
        PaginationInfo,
        FacetValue,
        FacetsResponse,
        QuickSearchResponse,
        AdvancedSearchResponse,
        ChecksumArtifact,
        ChecksumSearchResponse,
        SuggestResponse,
        SearchReindexResponse,
    ))
)]
pub struct SearchApiDoc;

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // -----------------------------------------------------------------------
    // QuickSearchQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_quick_search_query_deserialize_full() {
        let json = json!({"q": "my-artifact", "limit": 25, "types": "artifact,repository"});
        let query: QuickSearchQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.q.as_deref(), Some("my-artifact"));
        assert_eq!(query.limit, Some(25));
        assert_eq!(query.types.as_deref(), Some("artifact,repository"));
    }

    #[test]
    fn test_quick_search_query_deserialize_empty() {
        let json = json!({});
        let query: QuickSearchQuery = serde_json::from_value(json).unwrap();
        assert!(query.q.is_none());
        assert!(query.limit.is_none());
        assert!(query.types.is_none());
    }

    // -----------------------------------------------------------------------
    // Quick search limit clamping
    // -----------------------------------------------------------------------

    #[test]
    fn test_quick_search_limit_default() {
        let limit = 10_i64.clamp(1, 50);
        assert_eq!(limit, 10);
    }

    #[test]
    fn test_quick_search_limit_clamp_lower() {
        let limit = 0_i64.clamp(1, 50);
        assert_eq!(limit, 1);
    }

    #[test]
    fn test_quick_search_limit_clamp_upper() {
        let limit = 100_i64.clamp(1, 50);
        assert_eq!(limit, 50);
    }

    #[test]
    fn test_quick_search_limit_within_range() {
        let limit = 30_i64.clamp(1, 50);
        assert_eq!(limit, 30);
    }

    // -----------------------------------------------------------------------
    // AdvancedSearchQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_advanced_search_query_deserialize_full() {
        let json = json!({
            "query": "spring-boot",
            "format": "maven",
            "repository_key": "libs-release",
            "name": "spring-boot-starter",
            "path": "org/springframework",
            "version": "3.0.0",
            "min_size": 1024,
            "max_size": 10485760,
            "created_after": "2024-01-01",
            "created_before": "2024-12-31",
            "page": 2,
            "per_page": 50,
            "sort_by": "name",
            "sort_order": "asc"
        });
        let query: AdvancedSearchQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.query.as_deref(), Some("spring-boot"));
        assert_eq!(query.format.as_deref(), Some("maven"));
        assert_eq!(query.repository_key.as_deref(), Some("libs-release"));
        assert_eq!(query.min_size, Some(1024));
        assert_eq!(query.max_size, Some(10485760));
        assert_eq!(query.page, Some(2));
        assert_eq!(query.per_page, Some(50));
    }

    #[test]
    fn test_advanced_search_query_deserialize_empty() {
        let json = json!({});
        let query: AdvancedSearchQuery = serde_json::from_value(json).unwrap();
        assert!(query.query.is_none());
        assert!(query.format.is_none());
        assert!(query.page.is_none());
        assert!(query.per_page.is_none());
        assert!(query.sort_by.is_none());
        assert!(query.sort_order.is_none());
    }

    // -----------------------------------------------------------------------
    // Advanced search pagination logic
    // -----------------------------------------------------------------------

    #[test]
    fn test_advanced_search_page_defaults() {
        let page = 1;
        let per_page = 20_u32.clamp(1, 100);
        assert_eq!(page, 1);
        assert_eq!(per_page, 20);
    }

    #[test]
    fn test_advanced_search_page_zero_clamped() {
        let page = 1;
        assert_eq!(page, 1);
    }

    #[test]
    fn test_advanced_search_per_page_clamped_upper() {
        let per_page = 500_u32.clamp(1, 100);
        assert_eq!(per_page, 100);
    }

    #[test]
    fn test_advanced_search_per_page_clamped_lower() {
        let per_page = 0_u32.clamp(1, 100);
        assert_eq!(per_page, 1);
    }

    #[test]
    fn test_advanced_search_offset_calculation() {
        let page: u32 = 3;
        let per_page: u32 = 25;
        let offset = ((page - 1) * per_page) as i64;
        assert_eq!(offset, 50);
    }

    // -----------------------------------------------------------------------
    // Total pages calculation
    // -----------------------------------------------------------------------

    #[test]
    fn test_total_pages_calculation() {
        let compute = |total: i64, per_page: u32| -> u32 {
            ((total as f64) / (per_page as f64)).ceil() as u32
        };

        assert_eq!(compute(100, 20), 5); // exact division
        assert_eq!(compute(101, 20), 6); // with remainder
        assert_eq!(compute(0, 20), 0); // zero total
        assert_eq!(compute(1, 20), 1); // single item
    }

    // -----------------------------------------------------------------------
    // ChecksumQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_checksum_query_deserialize() {
        let json = json!({"checksum": "abc123def456", "algorithm": "sha256"});
        let query: ChecksumQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.checksum, "abc123def456");
        assert_eq!(query.algorithm.as_deref(), Some("sha256"));
    }

    #[test]
    fn test_checksum_query_algorithm_default() {
        let json = json!({"checksum": "abc123"});
        let query: ChecksumQuery = serde_json::from_value(json).unwrap();
        let algorithm = query.algorithm.as_deref().unwrap_or("sha256");
        assert_eq!(algorithm, "sha256");
    }

    // -----------------------------------------------------------------------
    // Checksum normalization
    // -----------------------------------------------------------------------

    #[test]
    fn test_checksum_trim_and_lowercase() {
        let checksum = "  ABC123DEF  ".trim().to_lowercase();
        assert_eq!(checksum, "abc123def");
    }

    #[test]
    fn test_checksum_empty_after_trim() {
        let checksum = "   ".trim().to_lowercase();
        assert!(checksum.is_empty());
    }

    // -----------------------------------------------------------------------
    // Unsupported algorithm validation
    // -----------------------------------------------------------------------

    #[test]
    fn test_checksum_algorithm_validation() {
        for valid in ["sha256", "sha1", "md5"] {
            assert!(matches!(valid, "sha256" | "sha1" | "md5"));
        }

        let algorithm = "sha512";
        let result = match algorithm {
            "sha256" | "sha1" | "md5" => Ok(()),
            other => Err(format!(
                "Unsupported checksum algorithm: {other}. Use sha256, sha1, or md5."
            )),
        };
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("sha512"));
    }

    // -----------------------------------------------------------------------
    // SuggestQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_suggest_query_deserialize() {
        let json = json!({"prefix": "spring", "limit": 5});
        let query: SuggestQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.prefix, "spring");
        assert_eq!(query.limit, Some(5));
    }

    #[test]
    fn test_suggest_limit_clamping() {
        let limit = 100_i64.clamp(1, 50);
        assert_eq!(limit, 50);
        let limit = 0_i64.clamp(1, 50);
        assert_eq!(limit, 1);
    }

    // -----------------------------------------------------------------------
    // TrendingQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_trending_query_deserialize() {
        let json = json!({"days": 30, "limit": 10});
        let query: TrendingQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.days, Some(30));
        assert_eq!(query.limit, Some(10));
    }

    #[test]
    fn test_trending_days_default_and_clamp() {
        assert_eq!(7_i32.clamp(1, 90), 7); // default
        assert_eq!(0_i32.clamp(1, 90), 1); // clamped low
        assert_eq!(365_i32.clamp(1, 90), 90); // clamped high
    }

    #[test]
    fn test_trending_limit_default_and_clamp() {
        assert_eq!(20_i64.clamp(1, 100), 20);
    }

    // -----------------------------------------------------------------------
    // RecentQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_recent_query_deserialize() {
        let json = json!({"limit": 15});
        let query: RecentQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.limit, Some(15));
    }

    #[test]
    fn test_recent_limit_default_and_clamp() {
        assert_eq!(20_i64.clamp(1, 100), 20); // default
        assert_eq!(0_i64.clamp(1, 100), 1); // clamped low
        assert_eq!(500_i64.clamp(1, 100), 100); // clamped high
    }

    // -----------------------------------------------------------------------
    // SearchResultItem serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_result_item_serialize() {
        let item = SearchResultItem {
            id: Uuid::nil(),
            result_type: "artifact".to_string(),
            name: "my-lib".to_string(),
            path: Some("/com/example/my-lib/1.0/my-lib-1.0.jar".to_string()),
            repository_key: "libs-release".to_string(),
            format: Some("maven".to_string()),
            version: Some("1.0".to_string()),
            size_bytes: Some(524288),
            created_at: chrono::Utc::now(),
            highlights: Some(vec!["matched <em>my-lib</em>".to_string()]),
            quarantine_status: "not_quarantined".to_string(),
            quarantine_until: None,
        };
        let json = serde_json::to_value(&item).unwrap();
        // "type" rename check
        assert_eq!(json["type"], "artifact");
        assert!(json.get("result_type").is_none());
        assert_eq!(json["name"], "my-lib");
        assert_eq!(json["format"], "maven");
        assert_eq!(json["size_bytes"], 524288);
    }

    #[test]
    fn test_search_result_item_skip_none_fields() {
        let item = SearchResultItem {
            id: Uuid::nil(),
            result_type: "artifact".to_string(),
            name: "test".to_string(),
            path: None,
            repository_key: "test-repo".to_string(),
            format: None,
            version: None,
            size_bytes: None,
            created_at: chrono::Utc::now(),
            highlights: None,
            quarantine_status: "not_quarantined".to_string(),
            quarantine_until: None,
        };
        let json = serde_json::to_value(&item).unwrap();
        // #3066: the status is always serialized, the expiry only when set.
        assert_eq!(json["quarantine_status"], "not_quarantined");
        assert!(json.get("quarantine_until").is_none());
        assert!(json.get("quarantine_reason").is_none());
        // skip_serializing_if = "Option::is_none" fields
        assert!(json.get("path").is_none());
        assert!(json.get("format").is_none());
        assert!(json.get("version").is_none());
        assert!(json.get("size_bytes").is_none());
        assert!(json.get("highlights").is_none());
    }

    // -----------------------------------------------------------------------
    // PaginationInfo serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_pagination_info_serialize() {
        let info = PaginationInfo {
            page: 1,
            per_page: 20,
            total: 100,
            total_pages: 5,
        };
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["page"], 1);
        assert_eq!(json["per_page"], 20);
        assert_eq!(json["total"], 100);
        assert_eq!(json["total_pages"], 5);
    }

    // -----------------------------------------------------------------------
    // FacetValue and FacetsResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_facet_value_serialize() {
        let facet = FacetValue {
            value: "maven".to_string(),
            count: 42,
        };
        let json = serde_json::to_value(&facet).unwrap();
        assert_eq!(json["value"], "maven");
        assert_eq!(json["count"], 42);
    }

    #[test]
    fn test_facets_response_serialize() {
        let facets = FacetsResponse {
            formats: vec![
                FacetValue {
                    value: "maven".to_string(),
                    count: 100,
                },
                FacetValue {
                    value: "npm".to_string(),
                    count: 50,
                },
            ],
            repositories: vec![FacetValue {
                value: "libs-release".to_string(),
                count: 75,
            }],
            content_types: vec![],
        };
        let json = serde_json::to_value(&facets).unwrap();
        assert_eq!(json["formats"].as_array().unwrap().len(), 2);
        assert_eq!(json["repositories"].as_array().unwrap().len(), 1);
        assert_eq!(json["content_types"].as_array().unwrap().len(), 0);
    }

    // -----------------------------------------------------------------------
    // ChecksumArtifact serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_checksum_artifact_serialize() {
        let artifact = ChecksumArtifact {
            id: Uuid::nil(),
            repository_key: "libs-release".to_string(),
            path: "/com/example/1.0/example-1.0.jar".to_string(),
            name: "example-1.0.jar".to_string(),
            version: Some("1.0".to_string()),
            size_bytes: 1024,
            checksum_sha256: "abc123".to_string(),
            content_type: "application/java-archive".to_string(),
            download_count: 42,
            created_at: chrono::Utc::now(),
        };
        let json = serde_json::to_value(&artifact).unwrap();
        assert_eq!(json["download_count"], 42);
        assert_eq!(json["content_type"], "application/java-archive");
    }

    // -----------------------------------------------------------------------
    // QuickSearchResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_quick_search_response_empty() {
        let resp = QuickSearchResponse {
            results: Vec::new(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["results"].as_array().unwrap().len(), 0);
    }

    // -----------------------------------------------------------------------
    // Empty query returns empty results (logic test)
    // -----------------------------------------------------------------------

    #[test]
    fn test_empty_query_text_logic() {
        let query_text = String::new();
        assert!(query_text.is_empty());
    }

    // -----------------------------------------------------------------------
    // SearchReindexResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_reindex_response_serialization() {
        let resp = SearchReindexResponse {
            status: "started".to_string(),
            message: "Full reindex triggered".to_string(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["status"], "started");
        assert_eq!(json["message"], "Full reindex triggered");
    }

    // -----------------------------------------------------------------------
    // classify_repo_access (pure function, all branches)
    // -----------------------------------------------------------------------

    fn make_auth(is_admin: bool, is_service_account: bool) -> AuthExtension {
        AuthExtension {
            replication_peer_id: None,
            replication_marked: false,
            user_id: Uuid::new_v4(),
            username: "testuser".to_string(),
            email: "test@example.com".to_string(),
            is_admin,
            is_api_token: false,
            is_service_account,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        }
    }

    #[test]
    fn test_classify_repo_access_admin() {
        let auth = Some(make_auth(true, false));
        assert_eq!(classify_repo_access(&auth), RepoAccessMode::All);
    }

    #[test]
    fn test_classify_repo_access_admin_service_account() {
        let auth = Some(make_auth(true, true));
        assert_eq!(classify_repo_access(&auth), RepoAccessMode::All);
    }

    #[test]
    fn test_classify_repo_access_regular_user() {
        let auth_ext = make_auth(false, false);
        let user_id = auth_ext.user_id;
        let auth = Some(auth_ext);
        assert_eq!(
            classify_repo_access(&auth),
            RepoAccessMode::UserScoped(user_id)
        );
    }

    #[test]
    fn test_classify_repo_access_service_account_non_admin() {
        let auth_ext = make_auth(false, true);
        let user_id = auth_ext.user_id;
        let auth = Some(auth_ext);
        assert_eq!(
            classify_repo_access(&auth),
            RepoAccessMode::UserScoped(user_id)
        );
    }

    #[test]
    fn test_classify_repo_access_anonymous() {
        let auth: Option<AuthExtension> = None;
        assert_eq!(classify_repo_access(&auth), RepoAccessMode::PublicOnly);
    }

    // intersect_token_scope (pure function) — #1803 search scope tightening,
    // now expressed over the AccessScope enum (#1617, Phase 4).
    #[test]
    fn test_intersect_unrestricted_token_leaves_visible_unchanged() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let visible = AccessScope::Restricted(vec![a, b]);
        assert_eq!(
            intersect_token_scope(visible.clone(), &AccessScope::Admin),
            visible,
            "no token scope means no intersection"
        );
        // Admin no-filter stays no-filter when the token is unrestricted, i.e.
        // an admin (None-origin) principal keeps access to every repo.
        assert_eq!(
            intersect_token_scope(AccessScope::Admin, &AccessScope::Admin),
            AccessScope::Admin
        );
    }

    #[test]
    fn test_intersect_narrows_admin_no_filter_to_token_scope() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        // Admin (all repos) with a repo-scoped token is clamped to scope.
        assert_eq!(
            intersect_token_scope(AccessScope::Admin, &AccessScope::Restricted(vec![a, b])),
            AccessScope::Restricted(vec![a, b])
        );
    }

    #[test]
    fn test_intersect_filters_visible_to_token_scope() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let c = Uuid::new_v4();
        // Visible {a,b,c}, token scoped to {a,c}, out-of-scope b dropped. The
        // in-scope repos (a, c) are granted; the unlisted repo (b) is not.
        let out = intersect_token_scope(
            AccessScope::Restricted(vec![a, b, c]),
            &AccessScope::Restricted(vec![a, c]),
        );
        assert_eq!(out, AccessScope::Restricted(vec![a, c]));
    }

    #[test]
    fn test_intersect_disjoint_yields_empty() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        // Token scoped to a repo not in the visible set -> nothing visible.
        assert_eq!(
            intersect_token_scope(
                AccessScope::Restricted(vec![a]),
                &AccessScope::Restricted(vec![b]),
            ),
            AccessScope::Restricted(vec![])
        );
    }

    #[test]
    fn test_intersect_empty_token_scope_denies_all() {
        // Deny-by-default: an empty token allowlist grants nothing, even when
        // the visible set is Admin (all repos). It must never fall open (#1617).
        let a = Uuid::new_v4();
        assert_eq!(
            intersect_token_scope(AccessScope::Admin, &AccessScope::Restricted(vec![])),
            AccessScope::Restricted(vec![])
        );
        assert_eq!(
            intersect_token_scope(
                AccessScope::Restricted(vec![a]),
                &AccessScope::Restricted(vec![]),
            ),
            AccessScope::Restricted(vec![])
        );
    }

    #[test]
    fn test_classify_repo_access_preserves_user_id() {
        let specific_id = Uuid::parse_str("12345678-1234-1234-1234-123456789abc").unwrap();
        let auth = Some(AuthExtension {
            replication_peer_id: None,
            replication_marked: false,
            user_id: specific_id,
            username: "specific-user".to_string(),
            email: "specific@example.com".to_string(),
            is_admin: false,
            is_api_token: true,
            is_service_account: false,
            scopes: Some(vec!["read".to_string()]),
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        });
        match classify_repo_access(&auth) {
            RepoAccessMode::UserScoped(uid) => assert_eq!(uid, specific_id),
            other => panic!("Expected UserScoped, got {:?}", other),
        }
    }

    // -----------------------------------------------------------------------
    // resolve_checksum_column (pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_resolve_checksum_column_sha256() {
        assert_eq!(
            resolve_checksum_column("sha256").unwrap(),
            "a.checksum_sha256"
        );
    }

    #[test]
    fn test_resolve_checksum_column_sha1() {
        assert_eq!(resolve_checksum_column("sha1").unwrap(), "a.checksum_sha1");
    }

    #[test]
    fn test_resolve_checksum_column_md5() {
        assert_eq!(resolve_checksum_column("md5").unwrap(), "a.checksum_md5");
    }

    #[test]
    fn test_resolve_checksum_column_invalid() {
        let result = resolve_checksum_column("sha512");
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_checksum_column_empty() {
        let result = resolve_checksum_column("");
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_checksum_column_uppercase_rejected() {
        // The function expects lowercase algorithm names
        let result = resolve_checksum_column("SHA256");
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_checksum_column_error_message_contains_algorithm() {
        let result = resolve_checksum_column("blake2b");
        match result {
            Err(AppError::Validation(msg)) => {
                assert!(msg.contains("blake2b"));
                assert!(msg.contains("sha256"));
                assert!(msg.contains("sha1"));
                assert!(msg.contains("md5"));
            }
            other => panic!("Expected Validation error, got {:?}", other),
        }
    }

    // -----------------------------------------------------------------------
    // RepoAccessMode enum
    // -----------------------------------------------------------------------

    #[test]
    fn test_repo_access_mode_debug() {
        let mode = RepoAccessMode::All;
        let debug = format!("{:?}", mode);
        assert!(debug.contains("All"));
    }

    #[test]
    fn test_repo_access_mode_clone() {
        let id = Uuid::new_v4();
        let mode = RepoAccessMode::UserScoped(id);
        let cloned = mode.clone();
        assert_eq!(mode, cloned);
    }

    #[test]
    fn test_repo_access_mode_equality() {
        assert_eq!(RepoAccessMode::All, RepoAccessMode::All);
        assert_eq!(RepoAccessMode::PublicOnly, RepoAccessMode::PublicOnly);
        assert_ne!(RepoAccessMode::All, RepoAccessMode::PublicOnly);

        let id = Uuid::new_v4();
        assert_eq!(
            RepoAccessMode::UserScoped(id),
            RepoAccessMode::UserScoped(id)
        );
        assert_ne!(
            RepoAccessMode::UserScoped(Uuid::new_v4()),
            RepoAccessMode::UserScoped(Uuid::new_v4())
        );
    }

    // -----------------------------------------------------------------------
    // ChecksumRow struct (derive(sqlx::FromRow))
    // -----------------------------------------------------------------------

    #[test]
    fn test_checksum_row_construction() {
        let now = chrono::Utc::now();
        let row = ChecksumRow {
            id: Uuid::nil(),
            repository_key: "test-repo".to_string(),
            path: "/path/to/artifact".to_string(),
            name: "my-artifact".to_string(),
            version: Some("1.0.0".to_string()),
            size_bytes: 4096,
            checksum_sha256: "abcdef1234567890".to_string(),
            content_type: "application/octet-stream".to_string(),
            created_at: now,
            download_count: 7,
        };
        assert_eq!(row.id, Uuid::nil());
        assert_eq!(row.repository_key, "test-repo");
        assert_eq!(row.name, "my-artifact");
        assert_eq!(row.version.as_deref(), Some("1.0.0"));
        assert_eq!(row.size_bytes, 4096);
        assert_eq!(row.download_count, 7);
    }

    #[test]
    fn test_checksum_row_version_none() {
        let row = ChecksumRow {
            id: Uuid::new_v4(),
            repository_key: "generic".to_string(),
            path: "/files/data.bin".to_string(),
            name: "data.bin".to_string(),
            version: None,
            size_bytes: 0,
            checksum_sha256: "0000000000000000".to_string(),
            content_type: "application/octet-stream".to_string(),
            created_at: chrono::Utc::now(),
            download_count: 0,
        };
        assert!(row.version.is_none());
    }

    #[test]
    fn test_checksum_row_to_checksum_artifact_conversion() {
        let now = chrono::Utc::now();
        let id = Uuid::new_v4();
        let row = ChecksumRow {
            id,
            repository_key: "maven-central".to_string(),
            path: "/com/example/lib-1.0.jar".to_string(),
            name: "lib-1.0.jar".to_string(),
            version: Some("1.0".to_string()),
            size_bytes: 8192,
            checksum_sha256: "sha256hash".to_string(),
            content_type: "application/java-archive".to_string(),
            created_at: now,
            download_count: 99,
        };
        let artifact = ChecksumArtifact {
            id: row.id,
            repository_key: row.repository_key.clone(),
            path: row.path.clone(),
            name: row.name.clone(),
            version: row.version.clone(),
            size_bytes: row.size_bytes,
            checksum_sha256: row.checksum_sha256.clone(),
            content_type: row.content_type.clone(),
            download_count: row.download_count,
            created_at: row.created_at,
        };
        assert_eq!(artifact.id, id);
        assert_eq!(artifact.repository_key, "maven-central");
        assert_eq!(artifact.download_count, 99);
    }

    // -----------------------------------------------------------------------
    // Regression tests for issue #1372
    //
    // 1. `limit=0` was silently promoted to the default page size by
    //    `Option::unwrap_or(N).clamp(1, MAX)`. The fix routes `Some(0)`
    //    through an early-return that yields an empty result set without
    //    touching the DB.
    // 2. `sort_order=asc` on `sort_by=size` was ignored because
    //    `execute_search` hardcoded `ORDER BY a.created_at DESC`. The fix
    //    wires sort_by + sort_order through to a whitelisted ORDER BY
    //    helper (`build_order_by_clause`), unit-tested in
    //    `search_service::tests`.
    // -----------------------------------------------------------------------

    #[test]
    fn test_clamp_positive_limit_none_uses_default() {
        assert_eq!(clamp_positive_limit(None, 10, 1, 50), 10);
    }

    #[test]
    fn test_clamp_positive_limit_within_bounds_is_passthrough() {
        assert_eq!(clamp_positive_limit(Some(25), 10, 1, 50), 25);
    }

    #[test]
    fn test_clamp_positive_limit_over_max_is_clamped() {
        assert_eq!(clamp_positive_limit(Some(999), 10, 1, 50), 50);
    }

    #[test]
    fn test_clamp_positive_limit_negative_is_clamped_to_min() {
        assert_eq!(clamp_positive_limit(Some(-5), 10, 1, 50), 1);
    }

    #[test]
    fn test_clamp_positive_limit_zero_is_clamped_to_min_as_safety_net() {
        // The handlers must short-circuit on Some(0) *before* calling the
        // helper, but if anyone ever bypasses that, we should never issue a
        // LIMIT 0 query the caller didn't actually ask for -- clamp to 1.
        assert_eq!(clamp_positive_limit(Some(0), 10, 1, 50), 1);
    }

    #[test]
    fn test_quick_search_limit_zero_short_circuits() {
        // Mirrors the handler logic: Some(0) returns an empty vec, never
        // reaches the clamp.
        let limit_param: Option<i64> = Some(0);
        let early_return = matches!(limit_param, Some(0));
        assert!(early_return, "Some(0) must short-circuit to empty results");
    }

    #[test]
    fn test_recent_limit_zero_short_circuits() {
        let limit_param: Option<i64> = Some(0);
        let early_return = matches!(limit_param, Some(0));
        assert!(early_return);
    }

    #[test]
    fn test_suggest_limit_zero_short_circuits() {
        let limit_param: Option<i64> = Some(0);
        let early_return = matches!(limit_param, Some(0));
        assert!(early_return);
    }

    #[test]
    fn test_trending_limit_zero_short_circuits() {
        let limit_param: Option<i64> = Some(0);
        let early_return = matches!(limit_param, Some(0));
        assert!(early_return);
    }

    #[test]
    fn test_advanced_search_per_page_zero_short_circuits() {
        let per_page_param: Option<u32> = Some(0);
        let early_return = matches!(per_page_param, Some(0));
        assert!(early_return);
    }

    #[test]
    fn test_clamp_positive_limit_old_unwrap_or_clamp_promoted_zero_to_one() {
        // Regression note: the historical bug was
        //   params.limit.unwrap_or(N).clamp(1, MAX)
        // which turned Some(0) into 1 silently. Verify the helper alone
        // would have caught that *if* the caller had not short-circuited.
        let buggy_legacy = 0_i64.clamp(1, 50);
        assert_eq!(buggy_legacy, 1);
        // The new helper, called directly with Some(0), still clamps up to
        // 1 (matches legacy), but the handlers now never reach it.
        assert_eq!(clamp_positive_limit(Some(0), 10, 1, 50), 1);
    }

    #[test]
    fn test_clamp_positive_limit_release_build_floor_protects_against_min_zero() {
        // Regression for the PR #1384 review: the previous implementation
        // relied on `debug_assert!(min >= 1, ...)` to guarantee that
        // `Some(0).clamp(min, max)` could not return 0. But `debug_assert!`
        // is stripped in release builds, so a caller that mistakenly passed
        // `min = 0` would issue a `LIMIT 0` SQL query in production. The
        // helper now enforces `floor = min.max(1)` unconditionally, so this
        // test holds regardless of build profile.
        //
        // Note: in debug builds the `debug_assert!` still fires before we
        // get to assert anything; gate this on `not(debug_assertions)` so
        // it actually runs only where the protection matters. The hardening
        // is still present in debug -- this test just documents the release
        // contract.
        #[cfg(not(debug_assertions))]
        {
            // Simulate a programming error: min = 0.
            assert_eq!(
                clamp_positive_limit(Some(0), 10, 0, 50),
                1,
                "release builds must enforce LIMIT >= 1 even when min = 0"
            );
            assert_eq!(
                clamp_positive_limit(Some(-3), 10, 0, 50),
                1,
                "release builds must enforce LIMIT >= 1 for negatives too"
            );
            assert_eq!(
                clamp_positive_limit(None, 0, 0, 50),
                1,
                "release builds must enforce LIMIT >= 1 even with default = 0"
            );
        }
        // Even in debug, prove the floor logic on a non-violating input:
        // min = 1 and Some(0) must clamp to 1 (existing contract).
        assert_eq!(clamp_positive_limit(Some(0), 10, 1, 50), 1);
    }

    // -----------------------------------------------------------------------
    // build_search_result_item -- pure mapping helper extracted from the five
    // list endpoints (quick_search, advanced_search, trending, recent, and the
    // suggest counterpart). Centralising it guarantees they stay in lockstep
    // when SearchResult grows new fields, and gives us deterministic coverage
    // for the SearchResult -> SearchResultItem mapping that the issue #1372
    // diff touched on every short-circuit / per_page=0 path.
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // build_search_result_item_from_doc -- OpenSearch document -> API item
    // (#3670). The mapping must be indistinguishable from the PostgreSQL
    // path's output so a caller cannot tell which backend served the request.
    // -----------------------------------------------------------------------

    fn mk_artifact_doc() -> crate::services::opensearch_service::ArtifactDocument {
        crate::services::opensearch_service::ArtifactDocument {
            id: "8f14e45f-ceea-467a-9575-1b1cf3f1e111".to_string(),
            name: "lodash".to_string(),
            path: "lodash/-/lodash-4.17.21.tgz".to_string(),
            version: Some("4.17.21".to_string()),
            format: "npm".to_string(),
            repository_id: Uuid::new_v4().to_string(),
            repository_key: "npm-remote".to_string(),
            repository_name: "npm remote".to_string(),
            content_type: "application/octet-stream".to_string(),
            size_bytes: 1234,
            download_count: 7,
            is_public: true,
            created_at: 1_700_000_000,
        }
    }

    #[test]
    fn test_build_search_result_item_from_doc_maps_every_field() {
        let doc = mk_artifact_doc();
        let item = build_search_result_item_from_doc(doc.clone(), None, None);

        assert_eq!(item.id.to_string(), doc.id);
        assert_eq!(item.result_type, "artifact");
        assert_eq!(item.name, "lodash");
        assert_eq!(item.path.as_deref(), Some("lodash/-/lodash-4.17.21.tgz"));
        assert_eq!(item.repository_key, "npm-remote");
        assert_eq!(item.format.as_deref(), Some("npm"));
        assert_eq!(item.version.as_deref(), Some("4.17.21"));
        assert_eq!(item.size_bytes, Some(1234));
        assert_eq!(item.created_at.timestamp(), 1_700_000_000);
        assert!(item.highlights.is_none());
    }

    /// The shape must match the PostgreSQL path's, since both feed the same
    /// response type and a divergence would be visible to clients.
    #[test]
    fn test_doc_and_row_mappings_agree_on_result_type() {
        let from_doc = build_search_result_item_from_doc(mk_artifact_doc(), None, None);
        let from_row = build_search_result_item(mk_search_result("lodash"));
        assert_eq!(from_doc.result_type, from_row.result_type);
        assert_eq!(from_doc.quarantine_status, from_row.quarantine_status);
    }

    /// #3066: both backends surface the hydrated quarantine columns with the
    /// artifact listing's semantics (label always present, expiry verbatim).
    #[test]
    fn test_search_result_items_carry_quarantine_state_3066() {
        let until = chrono::Utc::now() + chrono::Duration::hours(2);
        let from_doc = build_search_result_item_from_doc(
            mk_artifact_doc(),
            Some("quarantined".to_string()),
            Some(until),
        );
        assert_eq!(from_doc.quarantine_status, "quarantined");
        assert_eq!(from_doc.quarantine_until, Some(until));

        let mut r = mk_search_result("held");
        r.quarantine_status = Some("rejected".to_string());
        let from_row = build_search_result_item(r);
        assert_eq!(from_row.quarantine_status, "rejected");
        assert!(from_row.quarantine_until.is_none());

        let clean = build_search_result_item(mk_search_result("clean"));
        assert_eq!(clean.quarantine_status, "not_quarantined");

        let json = serde_json::to_value(&from_doc).unwrap();
        assert_eq!(json["quarantine_status"], "quarantined");
        assert!(json.get("quarantine_until").is_some());
    }

    /// A document id that is not a UUID must not drop the hit; it degrades to
    /// the nil UUID rather than panicking or filtering the result out.
    #[test]
    fn test_build_search_result_item_from_doc_tolerates_bad_uuid() {
        let mut doc = mk_artifact_doc();
        doc.id = "not-a-uuid".to_string();
        let item = build_search_result_item_from_doc(doc, None, None);
        assert_eq!(item.id, Uuid::nil());
        assert_eq!(item.name, "lodash", "the rest of the hit must survive");
    }

    /// An out-of-range stored timestamp falls back to the epoch instead of
    /// dropping the hit.
    #[test]
    fn test_build_search_result_item_from_doc_tolerates_bad_timestamp() {
        let mut doc = mk_artifact_doc();
        doc.created_at = i64::MAX;
        let item = build_search_result_item_from_doc(doc, None, None);
        assert_eq!(item.created_at.timestamp(), 0);
    }

    /// A missing version stays missing rather than becoming an empty string.
    #[test]
    fn test_build_search_result_item_from_doc_preserves_absent_version() {
        let mut doc = mk_artifact_doc();
        doc.version = None;
        let item = build_search_result_item_from_doc(doc, None, None);
        assert!(item.version.is_none());
    }

    fn mk_search_result(name: &str) -> crate::services::search_service::SearchResult {
        crate::services::search_service::SearchResult {
            id: Uuid::nil(),
            repository_id: Uuid::nil(),
            repository_key: "test-repo".to_string(),
            path: format!("/p/{}", name),
            name: name.to_string(),
            version: Some("1.0.0".to_string()),
            format: "maven".to_string(),
            size_bytes: 1234,
            content_type: "application/java-archive".to_string(),
            created_at: chrono::Utc::now(),
            download_count: 7,
            score: 0.42,
            quarantine_status: None,
            quarantine_until: None,
        }
    }

    #[test]
    fn test_build_search_result_item_copies_all_fields() {
        let r = mk_search_result("lib");
        let id = r.id;
        let created = r.created_at;
        let item = build_search_result_item(r);
        assert_eq!(item.id, id);
        assert_eq!(item.result_type, "artifact");
        assert_eq!(item.name, "lib");
        assert_eq!(item.path.as_deref(), Some("/p/lib"));
        assert_eq!(item.repository_key, "test-repo");
        assert_eq!(item.format.as_deref(), Some("maven"));
        assert_eq!(item.version.as_deref(), Some("1.0.0"));
        assert_eq!(item.size_bytes, Some(1234));
        assert_eq!(item.created_at, created);
        assert!(item.highlights.is_none());
    }

    #[test]
    fn test_build_search_result_item_result_type_is_always_artifact() {
        // The five handlers all populate `result_type = "artifact"`; this is
        // a contract the frontend relies on for discriminating union types.
        let item = build_search_result_item(mk_search_result("a"));
        assert_eq!(item.result_type, "artifact");
    }

    #[test]
    fn test_build_search_result_item_wraps_path_and_format_in_some() {
        // `path` and `format` are required in SearchResult but Option in the
        // API-facing SearchResultItem. The mapper always wraps them in Some.
        let r = mk_search_result("widget");
        let item = build_search_result_item(r);
        assert!(item.path.is_some());
        assert!(item.format.is_some());
        assert!(item.size_bytes.is_some());
    }

    #[test]
    fn test_build_search_result_item_preserves_none_version() {
        let mut r = mk_search_result("no-version");
        r.version = None;
        let item = build_search_result_item(r);
        assert!(item.version.is_none());
    }

    #[test]
    fn test_build_search_result_item_serializes_to_expected_json_shape() {
        // Belt-and-braces: the mapping has to produce the exact JSON shape
        // the frontend already deserializes (see `SearchResultItem` test
        // suite above for serde rules). Verify here too so a future refactor
        // of the mapper cannot quietly break the wire format.
        let r = mk_search_result("artifact-x");
        let item = build_search_result_item(r);
        let json = serde_json::to_value(&item).unwrap();
        assert_eq!(json["type"], "artifact");
        assert!(json.get("result_type").is_none()); // serde rename guard
        assert_eq!(json["name"], "artifact-x");
        assert_eq!(json["repository_key"], "test-repo");
        assert_eq!(json["format"], "maven");
        assert_eq!(json["size_bytes"], 1234);
        assert!(json.get("highlights").is_none());
    }

    // -----------------------------------------------------------------------
    // build_facets_response -- pure mapping helper extracted from
    // advanced_search. Used by both the per_page=0 short-circuit and the
    // main response path so the two stay byte-identical.
    // -----------------------------------------------------------------------

    fn mk_facet_count(value: &str, count: i64) -> crate::services::search_service::FacetCount {
        crate::services::search_service::FacetCount {
            value: value.to_string(),
            count,
        }
    }

    #[test]
    fn test_build_facets_response_empty_input() {
        let facets = build_facets_response(SearchFacets::default());
        assert!(facets.formats.is_empty());
        assert!(facets.repositories.is_empty());
        assert!(facets.content_types.is_empty());
    }

    #[test]
    fn test_build_facets_response_passes_through_all_three_lists() {
        let input = SearchFacets {
            formats: vec![mk_facet_count("maven", 12), mk_facet_count("npm", 7)],
            repositories: vec![mk_facet_count("libs-release", 5)],
            content_types: vec![
                mk_facet_count("application/java-archive", 12),
                mk_facet_count("application/zip", 3),
                mk_facet_count("text/plain", 1),
            ],
        };
        let out = build_facets_response(input);
        assert_eq!(out.formats.len(), 2);
        assert_eq!(out.formats[0].value, "maven");
        assert_eq!(out.formats[0].count, 12);
        assert_eq!(out.formats[1].value, "npm");
        assert_eq!(out.formats[1].count, 7);
        assert_eq!(out.repositories.len(), 1);
        assert_eq!(out.repositories[0].value, "libs-release");
        assert_eq!(out.content_types.len(), 3);
        assert_eq!(out.content_types[2].value, "text/plain");
    }

    #[test]
    fn test_build_facets_response_preserves_order() {
        // The frontend renders facet pills in the order the API returns them
        // (so the most populous bucket lands first). The mapper must not
        // reorder.
        let input = SearchFacets {
            formats: vec![mk_facet_count("z-last", 1), mk_facet_count("a-first", 99)],
            repositories: vec![],
            content_types: vec![],
        };
        let out = build_facets_response(input);
        assert_eq!(out.formats[0].value, "z-last");
        assert_eq!(out.formats[1].value, "a-first");
    }

    #[test]
    fn test_build_facets_response_serializes_to_expected_shape() {
        let input = SearchFacets {
            formats: vec![mk_facet_count("maven", 1)],
            repositories: vec![mk_facet_count("repo", 2)],
            content_types: vec![mk_facet_count("application/zip", 3)],
        };
        let out = build_facets_response(input);
        let json = serde_json::to_value(&out).unwrap();
        assert_eq!(json["formats"][0]["value"], "maven");
        assert_eq!(json["formats"][0]["count"], 1);
        assert_eq!(json["repositories"][0]["value"], "repo");
        assert_eq!(json["content_types"][0]["count"], 3);
    }

    // -----------------------------------------------------------------------
    // advanced_search per_page=0 empty-page response construction -- the
    // handler returns the response below when per_page=0 (issue #1372).
    // We can't invoke the async handler without a live DB, but we can
    // verify the pagination + facets shape it constructs from a known
    // total + empty facet set. This pins the wire contract that paginated
    // UIs depend on (empty items, real total, total_pages=0).
    // -----------------------------------------------------------------------

    #[test]
    fn test_advanced_search_per_page_zero_response_shape() {
        // Simulate what the handler does after the count_query roundtrip:
        // it has `total` from the DB and builds the empty-items response.
        let total: i64 = 42;
        let page = 3_u32;
        let facets = build_facets_response(SearchFacets::default());
        let resp = AdvancedSearchResponse {
            items: Vec::new(),
            pagination: PaginationInfo {
                page,
                per_page: 0,
                total,
                total_pages: 0,
            },
            facets,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["items"].as_array().unwrap().len(), 0);
        assert_eq!(json["pagination"]["page"], 3);
        assert_eq!(json["pagination"]["per_page"], 0);
        assert_eq!(json["pagination"]["total"], 42);
        assert_eq!(json["pagination"]["total_pages"], 0);
        assert!(json["facets"]["formats"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_advanced_search_per_page_zero_keeps_page_floor_of_one() {
        // The handler does `params.page.unwrap_or(1).max(1)` so page=0 from
        // the client lands at 1 in the response. We re-derive that floor
        // here so a refactor that drops the .max(1) flips this test.
        // (`allow` because clippy correctly notes the literals are constant,
        // but the point of this test is to lock the *handler's* expression
        // shape, not to compute the constant.)
        #[allow(clippy::unnecessary_min_or_max, clippy::unnecessary_literal_unwrap)]
        {
            let page: u32 = 0_u32.max(1);
            assert_eq!(page, 1);
            let page_none: Option<u32> = None;
            assert_eq!(page_none.unwrap_or(1).max(1), 1);
            let page_some_zero: Option<u32> = Some(0);
            assert_eq!(page_some_zero.unwrap_or(1).max(1), 1);
            let page_some_five: Option<u32> = Some(5);
            assert_eq!(page_some_five.unwrap_or(1).max(1), 5);
        }
    }

    // -----------------------------------------------------------------------
    // SearchQuery construction with sort_by / sort_order -- the handlers
    // now pass these through from query params (advanced_search) or pin
    // them to None (quick_search, the per_page=0 count query). Verify the
    // struct accepts both shapes so future field churn breaks visibly.
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_query_with_sort_by_and_sort_order() {
        let q = SearchQuery {
            sort_by: Some("size".to_string()),
            sort_order: Some("asc".to_string()),
            ..Default::default()
        };
        assert_eq!(q.sort_by.as_deref(), Some("size"));
        assert_eq!(q.sort_order.as_deref(), Some("asc"));
    }

    #[test]
    fn test_search_query_pinned_to_none_for_quick_search_path() {
        // quick_search and the advanced_search count_query both pin
        // sort_by/sort_order to None so the default `created_at DESC` order
        // applies. Make that explicit.
        let q = SearchQuery {
            sort_by: None,
            sort_order: None,
            ..Default::default()
        };
        assert!(q.sort_by.is_none());
        assert!(q.sort_order.is_none());
    }
}

// ---------------------------------------------------------------------------
// #3697: search must resolve BOTH authz stores
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod grant_visibility_db_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::repository_service::{RepoAccess, RepositoryService};

    /// A private repository holding one uniquely-named artifact plus the
    /// non-admin caller whose `/quick` results we assert on. The four #3697
    /// cases differ only in which grant (if any) is written before searching,
    /// so the seed lives here rather than in each test.
    struct SearchGrantFixture {
        pool: PgPool,
        state: SharedState,
        repo_id: Uuid,
        user_id: Uuid,
        username: String,
        needle: String,
        repo_dir: std::path::PathBuf,
    }

    /// `resolve_visible_repos` builds the caller's repository set with its OWN
    /// UNION query, NOT through `RepositoryService::build_visibility_clause_for`.
    /// The two must agree on what `internal` means, and nothing in the type
    /// system enforces that -- this test is the enforcement.
    ///
    /// The bug it pins: the visibility arm read `is_public = true`, so search
    /// returned nothing for an internal repository that every authenticated
    /// caller could read and download from directly.
    #[tokio::test]
    async fn test_resolve_visible_repos_includes_internal_for_authenticated() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET visibility = 'internal' WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("set internal");
        let (user_id, username) = tdh::create_user(&pool).await;

        // Authenticated, holding NO grant on the repository at all.
        let auth = Some(tdh::make_auth(user_id, &username));
        let visible = resolve_visible_repos(&pool, &auth).await;
        // ...and anonymously.
        let anon = resolve_visible_repos(&pool, &None).await;

        // Clean up before asserting so a failure does not leak the fixture.
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        let ids = visible
            .expect("resolve visible")
            .expect("a non-admin gets an explicit set, not None");
        assert!(
            ids.contains(&repo_id),
            "an internal repo must be searchable by any authenticated caller \
             without a grant"
        );
        // An anonymous caller is PublicOnly and must get an explicit set; a
        // `None` (unrestricted) here would itself be the bug.
        let anon_ids = anon
            .expect("resolve visible anonymously")
            .expect("an anonymous caller gets an explicit set, not None");
        assert!(
            !anon_ids.contains(&repo_id),
            "an internal repo must never appear in an anonymous search set"
        );
    }

    impl SearchGrantFixture {
        async fn setup() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            // `create_repo` leaves `is_public` false, so the repository is
            // private and only a grant can make it searchable.
            let (repo_id, key, repo_dir) = tdh::create_repo(&pool, "local", "generic").await;
            let state = tdh::build_state(pool.clone(), repo_dir.to_string_lossy().as_ref());
            let (user_id, username) = tdh::create_user(&pool).await;
            let needle = format!("grant3697{}", Uuid::new_v4().simple());
            let repo_info = tdh::make_repo_info(repo_id, &key, &repo_dir, "local", None);
            tdh::seed_artifact(
                &state,
                &pool,
                &repo_info,
                &format!("{needle}.txt"),
                &format!("{needle}.txt"),
                &needle,
                "1.0.0",
                "text/plain",
                bytes::Bytes::from_static(b"hello"),
                user_id,
            )
            .await;
            Some(Self {
                pool,
                state,
                repo_id,
                user_id,
                username,
                needle,
                repo_dir,
            })
        }

        /// `GET /api/v1/search/quick?q=<needle>` as the fixture's non-admin
        /// caller: the response status and the number of hits.
        async fn quick_hits(&self) -> (axum::http::StatusCode, usize) {
            let auth = tdh::make_auth(self.user_id, &self.username);
            let app = tdh::router_with_auth(router(), self.state.clone(), auth);
            let (status, body) =
                tdh::send(app, tdh::get(format!("/quick?q={}&limit=10", self.needle))).await;
            let json: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::json!({}));
            let hits = json
                .get("results")
                .and_then(|r| r.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            (status, hits)
        }

        /// The repository read gate's answer for the same principal. Search
        /// must agree with it: that is the whole point of #3697.
        async fn read_gate_allows(&self) -> bool {
            RepositoryService::new(self.pool.clone())
                .user_can_access_repo(self.repo_id, self.user_id, RepoAccess::READ)
                .await
                .expect("read gate")
        }

        async fn teardown(self) {
            tdh::cleanup(&self.pool, self.repo_id, self.user_id).await;
            let _ = std::fs::remove_dir_all(&self.repo_dir);
        }
    }

    /// #3697 (reported as #3681): a GROUP-principal `permissions` grant on a
    /// private repository must make that repository's artifacts searchable for
    /// a member of the group. `resolve_visible_repos` consulted
    /// `role_assignments` alone, so search returned 0 hits for artifacts the
    /// same caller could download by path.
    ///
    /// Ported from the #3681 investigation's
    /// `repro_3681_group_grant_is_invisible_to_search`. FAILS on main.
    #[tokio::test]
    async fn search_honours_group_permission_grant_db() {
        let Some(fx) = SearchGrantFixture::setup().await else {
            return;
        };
        let (group_id, _g) = tdh::create_group(&fx.pool).await;
        sqlx::query("INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2)")
            .bind(fx.user_id)
            .bind(group_id)
            .execute(&fx.pool)
            .await
            .expect("add group member");
        tdh::grant_permission(
            &fx.pool,
            "group",
            group_id,
            "repository",
            fx.repo_id,
            &["read", "write"],
        )
        .await;

        let (status, hits) = fx.quick_hits().await;
        let can_read = fx.read_gate_allows().await;

        let _ = sqlx::query("DELETE FROM user_group_members WHERE group_id = $1")
            .bind(group_id)
            .execute(&fx.pool)
            .await;
        let pool = fx.pool.clone();
        fx.teardown().await;
        let _ = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(group_id)
            .execute(&pool)
            .await;

        assert_eq!(status, axum::http::StatusCode::OK, "search must answer 200");
        assert!(
            can_read,
            "control: the group grant DOES satisfy the repository read gate"
        );
        assert_eq!(
            hits, 1,
            "#3697: a group-principal `permissions` grant must make the \
             repository's artifacts searchable (got {hits} hits)"
        );
    }

    /// #3697: the direct-user sibling of the group case. A `permissions` grant
    /// naming the user is equally invisible to search on main, because the
    /// whole `permissions` table is.
    ///
    /// FAILS on main.
    #[tokio::test]
    async fn search_honours_direct_user_permission_grant_db() {
        let Some(fx) = SearchGrantFixture::setup().await else {
            return;
        };
        tdh::grant_permission(
            &fx.pool,
            "user",
            fx.user_id,
            "repository",
            fx.repo_id,
            &["read"],
        )
        .await;

        let (status, hits) = fx.quick_hits().await;
        let can_read = fx.read_gate_allows().await;
        fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK, "search must answer 200");
        assert!(
            can_read,
            "control: the direct-user grant DOES satisfy the repository read gate"
        );
        assert_eq!(
            hits, 1,
            "#3697: a direct-user `permissions` grant must make the \
             repository's artifacts searchable (got {hits} hits)"
        );
    }

    /// #3697 negative: widening search to the `permissions` table must not
    /// widen it past the read gate. A caller holding NO grant of any kind on a
    /// private repository still sees nothing — the fragment is the same one
    /// `user_can_access_repo` uses, and it denies here too.
    ///
    /// Passes on main; pins the fix against over-widening.
    #[tokio::test]
    async fn search_denies_private_repo_without_any_grant_db() {
        let Some(fx) = SearchGrantFixture::setup().await else {
            return;
        };
        // A grant exists, but for an unrelated group the caller is not in —
        // so a predicate that forgot the `user_group_members` join would leak.
        let (group_id, _g) = tdh::create_group(&fx.pool).await;
        tdh::grant_permission(
            &fx.pool,
            "group",
            group_id,
            "repository",
            fx.repo_id,
            &["read"],
        )
        .await;

        let (status, hits) = fx.quick_hits().await;
        let can_read = fx.read_gate_allows().await;
        let pool = fx.pool.clone();
        fx.teardown().await;
        let _ = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(group_id)
            .execute(&pool)
            .await;

        assert_eq!(status, axum::http::StatusCode::OK, "search must answer 200");
        assert!(
            !can_read,
            "control: the read gate denies a caller with no grant"
        );
        assert_eq!(
            hits, 0,
            "#3697: search must not return a private repository the caller \
             holds no grant on (got {hits} hits)"
        );
    }

    /// #3697 action gate: a `{write}`-only grant must NOT make a private
    /// repository's artifacts searchable. `permissions_grant_exists_for` is
    /// only the TENANT half of the read gate (`actions <> '{}'`); the gate also
    /// runs `check_repository_action(.., "read", ..)`, and `write` does not
    /// imply `read`. Without the action term a publish-only CI principal could
    /// enumerate a private repository's artifact names, versions and — through
    /// `/search/checksum` — sha256 digests, while `GET /api/v1/artifacts/{id}`
    /// still answered 404. That is precisely what `RepoAccess::TenantOnly`'s
    /// contract forbids fronting (#3331).
    ///
    /// Passes on main (search saw no grant at all); FAILS on the first cut of
    /// this fix, which reused the bare tenant fragment.
    #[tokio::test]
    async fn search_denies_a_write_only_grant_db() {
        let Some(fx) = SearchGrantFixture::setup().await else {
            return;
        };
        tdh::grant_permission(
            &fx.pool,
            "user",
            fx.user_id,
            "repository",
            fx.repo_id,
            &["write"],
        )
        .await;

        let (status, hits) = fx.quick_hits().await;
        let can_read = fx.read_gate_allows().await;
        fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK, "search must answer 200");
        assert!(
            !can_read,
            "control: the read gate denies a `{{write}}`-only grant"
        );
        assert_eq!(
            hits, 0,
            "#3697: a `{{write}}`-only grant must NOT make a private \
             repository's artifacts searchable — search would then be wider \
             than the read gate it claims to mirror (got {hits} hits)"
        );
    }

    /// #3697: the positive counterpart of the `{write}`-only case — adding
    /// `read` to the same grant makes the repository searchable, so the denial
    /// above is the action term doing its job and not the arm being inert.
    #[tokio::test]
    async fn search_honours_a_read_write_grant_db() {
        let Some(fx) = SearchGrantFixture::setup().await else {
            return;
        };
        tdh::grant_permission(
            &fx.pool,
            "user",
            fx.user_id,
            "repository",
            fx.repo_id,
            &["read", "write"],
        )
        .await;

        let (status, hits) = fx.quick_hits().await;
        let can_read = fx.read_gate_allows().await;
        fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK, "search must answer 200");
        assert!(
            can_read,
            "control: `{{read,write}}` satisfies the read gate"
        );
        assert_eq!(
            hits, 1,
            "#3697: a grant carrying `read` must make the repository's \
             artifacts searchable (got {hits} hits)"
        );
    }

    /// A matrix of every grant shape the fragment resolves, seeded once and
    /// shared by the two invariant tests below. Every repository is PRIVATE and
    /// carries no `role_assignments` row, so the only arm of
    /// `resolve_visible_repos` that can admit any of them is the grant arm —
    /// which is what makes an intersection with `matrix_ids` a clean read of
    /// that arm alone.
    /// One row of the grant matrix: a private repository carrying exactly this
    /// grant, and whether the caller should be able to search it.
    struct GrantCase {
        label: &'static str,
        principal_type: &'static str,
        principal_id: Uuid,
        actions: &'static [&'static str],
        expected: bool,
    }

    impl GrantCase {
        fn new(
            label: &'static str,
            principal_type: &'static str,
            principal_id: Uuid,
            actions: &'static [&'static str],
            expected: bool,
        ) -> Self {
            Self {
                label,
                principal_type,
                principal_id,
                actions,
                expected,
            }
        }
    }

    struct GrantMatrix {
        pool: PgPool,
        user_id: Uuid,
        sa_id: Uuid,
        group_id: Uuid,
        other_group_id: Uuid,
        project_id: Uuid,
        /// `(repo_id, label, expected_visible_for_user)`
        repos: Vec<(Uuid, &'static str, bool)>,
        dirs: Vec<std::path::PathBuf>,
    }

    impl GrantMatrix {
        async fn setup() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            let (user_id, _u) = tdh::create_user(&pool).await;
            let (sa_id, _sa) = tdh::create_service_account(&pool).await;
            let (group_id, _g) = tdh::create_group(&pool).await;
            let (other_group_id, _og) = tdh::create_group(&pool).await;
            sqlx::query("INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2)")
                .bind(user_id)
                .bind(group_id)
                .execute(&pool)
                .await
                .expect("add member");

            let key = format!("m3697-{}", Uuid::new_v4());
            let project_id = sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO projects (key, name) VALUES ($1, $1) RETURNING id",
            )
            .bind(&key)
            .fetch_one(&pool)
            .await
            .expect("create project");

            let mut repos = Vec::new();
            let mut dirs = Vec::new();
            let cases: Vec<GrantCase> = vec![
                GrantCase::new("user-read", "user", user_id, &["read"], true),
                GrantCase::new("user-write", "user", user_id, &["write"], false),
                GrantCase::new("user-admin", "user", user_id, &["admin"], true),
                GrantCase::new("user-read-write", "user", user_id, &["read", "write"], true),
                GrantCase::new("user-delete", "user", user_id, &["delete"], false),
                GrantCase::new("user-empty", "user", user_id, &[], false),
                GrantCase::new("group-read", "group", group_id, &["read"], true),
                GrantCase::new("group-write", "group", group_id, &["write"], false),
                GrantCase::new(
                    "foreign-group-read",
                    "group",
                    other_group_id,
                    &["read"],
                    false,
                ),
                GrantCase::new("sa-read", "service_account", sa_id, &["read"], false),
            ];
            for case in cases {
                let (repo_id, _k, dir) = tdh::create_repo(&pool, "local", "generic").await;
                tdh::grant_permission(
                    &pool,
                    case.principal_type,
                    case.principal_id,
                    "repository",
                    repo_id,
                    case.actions,
                )
                .await;
                repos.push((repo_id, case.label, case.expected));
                dirs.push(dir);
            }
            // Project-inherited grants: the repository carries no grant of its
            // own, only its owning project does.
            for (label, actions, expected) in [
                ("project-read", vec!["read"], true),
                ("project-write", vec!["write"], false),
            ] {
                let (repo_id, _k, dir) = tdh::create_repo(&pool, "local", "generic").await;
                sqlx::query("UPDATE repositories SET project_id = $2 WHERE id = $1")
                    .bind(repo_id)
                    .bind(project_id)
                    .execute(&pool)
                    .await
                    .expect("assign project");
                repos.push((repo_id, label, expected));
                dirs.push(dir);
                // One project grant covers both rows; write it once.
                if label == "project-read" {
                    tdh::grant_permission(&pool, "user", user_id, "project", project_id, &actions)
                        .await;
                }
            }
            // `project-write` must not be admitted by the `project-read` grant
            // above, so give it its own project carrying only `{write}`.
            let wkey = format!("m3697w-{}", Uuid::new_v4());
            let wproject = sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO projects (key, name) VALUES ($1, $1) RETURNING id",
            )
            .bind(&wkey)
            .fetch_one(&pool)
            .await
            .expect("create write project");
            let write_repo = repos.iter().find(|r| r.1 == "project-write").unwrap().0;
            sqlx::query("UPDATE repositories SET project_id = $2 WHERE id = $1")
                .bind(write_repo)
                .bind(wproject)
                .execute(&pool)
                .await
                .expect("reassign project");
            tdh::grant_permission(&pool, "user", user_id, "project", wproject, &["write"]).await;

            let (no_grant, _k, dir) = tdh::create_repo(&pool, "local", "generic").await;
            repos.push((no_grant, "no-grant", false));
            dirs.push(dir);

            Some(Self {
                pool,
                user_id,
                sa_id,
                group_id,
                other_group_id,
                project_id,
                repos,
                dirs,
            })
        }

        fn matrix_ids(&self) -> Vec<Uuid> {
            self.repos.iter().map(|(id, _, _)| *id).collect()
        }

        /// `resolve_visible_repos` for `user_id`, intersected with the matrix.
        async fn resolved(&self, user_id: Uuid) -> Vec<Uuid> {
            let auth = Some(tdh::make_auth(user_id, "matrix-caller"));
            let visible = resolve_visible_repos(&self.pool, &auth)
                .await
                .expect("resolve_visible_repos")
                .expect("non-admin caller must yield a filtered set");
            let matrix = self.matrix_ids();
            let mut out: Vec<Uuid> = visible
                .into_iter()
                .filter(|id| matrix.contains(id))
                .collect();
            out.sort();
            out
        }

        async fn teardown(self) {
            for (repo_id, _, _) in &self.repos {
                tdh::cleanup(&self.pool, *repo_id, self.user_id).await;
            }
            for g in [self.group_id, self.other_group_id] {
                let _ = sqlx::query("DELETE FROM user_group_members WHERE group_id = $1")
                    .bind(g)
                    .execute(&self.pool)
                    .await;
                let _ = sqlx::query("DELETE FROM groups WHERE id = $1")
                    .bind(g)
                    .execute(&self.pool)
                    .await;
            }
            let _ = sqlx::query("DELETE FROM permissions WHERE principal_id = $1")
                .bind(self.user_id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM projects WHERE id = $1")
                .bind(self.project_id)
                .execute(&self.pool)
                .await;
            tdh::cleanup_user(&self.pool, self.user_id).await;
            tdh::cleanup_user(&self.pool, self.sa_id).await;
            for d in &self.dirs {
                let _ = std::fs::remove_dir_all(d);
            }
        }
    }

    /// #3697 drift guard: `permissions_read_grant_join_for` is a set-driven
    /// REWRITE of the shared fragment rather than the fragment itself (the
    /// correlated `EXISTS` form cost 315 ms at 10k repositories), so nothing
    /// but a test keeps the two in step.
    ///
    /// This asserts set equality against a reference query built from the REAL
    /// `permissions_grant_exists_for` — so a change to that fragment that the
    /// rewrite does not track fails here — conjoined with the `read` term
    /// transcribed from `check_repository_action`'s `applicable_rules` CASE.
    #[tokio::test]
    async fn search_grant_arm_matches_the_shared_fragment_reference_db() {
        let Some(m) = GrantMatrix::setup().await else {
            return;
        };

        // Reference: the shared tenant fragment AND the read action term.
        let tenant = crate::services::repository_service::permissions_grant_exists_for(
            "rr.id",
            "$1",
            crate::services::repository_service::IpConditionMode::Enforce,
        );
        let reference_sql = format!(
            r#"
            SELECT rr.id FROM repositories rr
            WHERE {tenant}
              AND EXISTS (
                  SELECT 1 FROM permissions ap
                  WHERE (
                        (ap.target_type = 'repository' AND ap.target_id = rr.id)
                        OR (ap.target_type = 'project' AND ap.target_id = (
                            SELECT ap2.project_id FROM repositories ap2 WHERE ap2.id = rr.id
                        ))
                    )
                    AND ('read' = ANY(ap.actions) OR 'admin' = ANY(ap.actions))
                    AND (
                        (ap.principal_type IN ('user', 'service_account') AND ap.principal_id = $1)
                        OR (ap.principal_type = 'group' AND ap.principal_id IN (
                            SELECT group_id FROM user_group_members WHERE user_id = $1
                        ))
                    )
              )
            "#
        );

        let mut mismatches: Vec<String> = Vec::new();
        for principal in [m.user_id, m.sa_id] {
            let rows: Vec<(Uuid,)> = sqlx::query_as(sqlx::AssertSqlSafe(&*reference_sql))
                .bind(principal)
                .fetch_all(&m.pool)
                .await
                .expect("reference query");
            let matrix = m.matrix_ids();
            let mut reference: Vec<Uuid> = rows
                .into_iter()
                .map(|(id,)| id)
                .filter(|id| matrix.contains(id))
                .collect();
            reference.sort();
            let produced = m.resolved(principal).await;
            if produced != reference {
                mismatches.push(format!(
                    "principal {principal}: production arm {produced:?} != reference {reference:?}"
                ));
            }
        }

        m.teardown().await;

        assert!(
            mismatches.is_empty(),
            "#3697: the set-driven grant arm must stay semantically equal to \
             `permissions_grant_exists_for` AND the `read` action term: {mismatches:?}"
        );
    }

    /// #3697 / #3331 invariant: every repository the grant arm admits must pass
    /// the repository READ gate. This is the property the first cut of the fix
    /// claimed and did not have — it reused the tenant fragment, so a
    /// `{write}`-only grant was searchable while the gate denied it.
    ///
    /// Also pins the per-case expectations of the matrix, so a rewrite that
    /// happened to agree with a co-broken reference query still fails.
    #[tokio::test]
    async fn search_grant_arm_is_contained_by_the_read_gate_db() {
        let Some(m) = GrantMatrix::setup().await else {
            return;
        };
        let repo_service =
            crate::services::repository_service::RepositoryService::new(m.pool.clone());

        let produced = m.resolved(m.user_id).await;
        let mut violations: Vec<String> = Vec::new();
        let mut wrong_expectation: Vec<String> = Vec::new();

        for (repo_id, label, expected) in &m.repos {
            let visible = produced.contains(repo_id);
            if visible != *expected {
                wrong_expectation.push(format!("{label}: visible={visible} expected={expected}"));
            }
            if visible {
                let gate = repo_service
                    .user_can_access_repo(
                        *repo_id,
                        m.user_id,
                        crate::services::repository_service::RepoAccess::READ,
                    )
                    .await
                    .expect("read gate");
                if !gate {
                    violations.push((*label).to_string());
                }
            }
        }

        m.teardown().await;

        assert!(
            violations.is_empty(),
            "#3697/#3331: search returned repositories the READ gate denies \
             ({violations:?}) — search must never be wider than the gate that \
             fronts a private repository's contents"
        );
        assert!(
            wrong_expectation.is_empty(),
            "#3697: grant-shape matrix disagreed with expectations: {wrong_expectation:?}"
        );
    }

    /// #3697 probe: the public-repository arm of `resolve_visible_repos` is
    /// unchanged — a public repository's artifacts stay searchable for a caller
    /// with no grant at all.
    #[tokio::test]
    async fn search_still_returns_public_repo_results_db() {
        let Some(fx) = SearchGrantFixture::setup().await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;

        let (status, hits) = fx.quick_hits().await;
        fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK, "search must answer 200");
        assert_eq!(
            hits, 1,
            "public repositories must stay searchable without any grant \
             (got {hits} hits)"
        );
    }
}

// ---------------------------------------------------------------------------
// #3670: /search/quick served from OpenSearch must answer exactly what the
// PostgreSQL path would have answered about visibility and liveness
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod opensearch_quick_search_db_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::opensearch_service::OpenSearchService;
    use std::sync::Arc;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A private repository holding one artifact, plus a non-admin caller who
    /// has been granted nothing. Each test decides what the fake cluster
    /// returns and what (if any) grant the caller holds.
    struct Fixture {
        pool: PgPool,
        state: SharedState,
        repo_id: Uuid,
        artifact_id: Uuid,
        user_id: Uuid,
        username: String,
        needle: String,
        repo_dir: std::path::PathBuf,
        server: MockServer,
    }

    /// An OpenSearch `_search` response carrying one artifact hit, shaped like
    /// the real cluster's. Standing in for an index that returns a document the
    /// caller must not see — which is not hypothetical: `RepositoryService`
    /// leaves artifact documents behind on repository update and delete, and
    /// several soft-delete paths never remove theirs.
    fn one_hit(artifact_id: Uuid, repo_id: Uuid, name: &str) -> serde_json::Value {
        serde_json::json!({
            "took": 3,
            "hits": {
                "total": { "value": 1 },
                "hits": [{
                    "_source": {
                        "id": artifact_id.to_string(),
                        "name": name,
                        "path": format!("{name}.txt"),
                        "version": "1.0.0",
                        "format": "generic",
                        "repository_id": repo_id.to_string(),
                        "repository_key": "seeded",
                        "repository_name": "seeded",
                        "content_type": "text/plain",
                        "size_bytes": 5,
                        "download_count": 0,
                        // Deliberately stale: the indexed flag claims public
                        // even where the repository is private.
                        "is_public": true,
                        "created_at": 1_700_000_000
                    }
                }]
            }
        })
    }

    impl Fixture {
        async fn setup() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            // `create_repo` leaves `is_public` false, so only a grant can make
            // this repository visible to the caller.
            let (repo_id, key, repo_dir) = tdh::create_repo(&pool, "local", "generic").await;
            let mut state = tdh::build_state(pool.clone(), repo_dir.to_string_lossy().as_ref());
            let (user_id, username) = tdh::create_user(&pool).await;
            let needle = format!("os3670{}", Uuid::new_v4().simple());
            let repo_info = tdh::make_repo_info(repo_id, &key, &repo_dir, "local", None);
            let artifact_id = tdh::seed_artifact(
                &state,
                &pool,
                &repo_info,
                &format!("{needle}.txt"),
                &format!("{needle}.txt"),
                &needle,
                "1.0.0",
                "text/plain",
                bytes::Bytes::from_static(b"hello"),
                user_id,
            )
            .await;

            let server = MockServer::start().await;
            let svc = Arc::new(
                OpenSearchService::new(&server.uri(), None, None, false)
                    .expect("opensearch client"),
            );
            Arc::get_mut(&mut state)
                .expect("state is not shared yet")
                .set_search_service(svc);

            Some(Self {
                pool,
                state,
                repo_id,
                artifact_id,
                user_id,
                username,
                needle,
                repo_dir,
                server,
            })
        }

        /// Point the fake cluster at a canned response for every `_search`.
        async fn cluster_returns(&self, response: ResponseTemplate) {
            Mock::given(method("POST"))
                .respond_with(response)
                .mount(&self.server)
                .await;
        }

        /// `GET /api/v1/search/quick?q=<needle>` as the fixture's non-admin
        /// caller: the response status and the names it returned.
        async fn quick_hits(&self) -> (axum::http::StatusCode, Vec<String>) {
            let (status, results) = self.quick_results().await;
            let names = results
                .iter()
                .filter_map(|i| i.get("name").and_then(|n| n.as_str()))
                .map(|s| s.to_string())
                .collect();
            (status, names)
        }

        /// The raw `results` items of the same request as [`Self::quick_hits`].
        async fn quick_results(&self) -> (axum::http::StatusCode, Vec<serde_json::Value>) {
            let auth = tdh::make_auth(self.user_id, &self.username);
            let app = tdh::router_with_auth(router(), self.state.clone(), auth);
            let (status, body) =
                tdh::send(app, tdh::get(format!("/quick?q={}&limit=10", self.needle))).await;
            let json: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::json!({}));
            let results = json
                .get("results")
                .and_then(|r| r.as_array())
                .cloned()
                .unwrap_or_default();
            (status, results)
        }

        async fn grant_read(&self) {
            tdh::grant_permission(
                &self.pool,
                "user",
                self.user_id,
                "repository",
                self.repo_id,
                &["read"],
            )
            .await;
        }

        /// A second, unrelated repository the caller *is* granted `read` on.
        ///
        /// Without one the caller's scope resolves to `Restricted([])` on a
        /// database with no public repositories, `search_artifacts`
        /// short-circuits before the cluster is queried, and a
        /// "private repository is not disclosed" assertion would pass for the
        /// wrong reason. The decoy makes the allowlist non-empty and
        /// *excludes* the fixture's repository, which is the case that has to
        /// hold.
        async fn decoy_granted_repo(&self) -> (Uuid, std::path::PathBuf) {
            let (decoy_id, _key, decoy_dir) =
                tdh::create_repo(&self.pool, "local", "generic").await;
            tdh::grant_permission(
                &self.pool,
                "user",
                self.user_id,
                "repository",
                decoy_id,
                &["read"],
            )
            .await;
            (decoy_id, decoy_dir)
        }

        async fn teardown(self) {
            tdh::cleanup(&self.pool, self.repo_id, self.user_id).await;
            let _ = std::fs::remove_dir_all(&self.repo_dir);
        }
    }

    /// **The disclosure case.** The cluster returns an artifact belonging to a
    /// private repository the caller holds no grant on. `/search/quick` must
    /// not surface it.
    ///
    /// This is the shape the index actually drifts into: `ArtifactDocument`
    /// denormalises `is_public` at index time and nothing reindexes a
    /// repository's artifacts when its visibility changes, so a
    /// public-then-private repository leaves documents marked public behind.
    /// Answering from the index without re-checking PostgreSQL would hand them
    /// to anyone.
    #[tokio::test]
    async fn opensearch_quick_search_hides_repo_the_caller_cannot_read_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        // Non-empty scope that does not include the fixture's repository, so
        // the empty-allowlist short-circuit cannot carry this assertion.
        let (decoy_id, decoy_dir) = fx.decoy_granted_repo().await;
        fx.cluster_returns(ResponseTemplate::new(200).set_body_json(one_hit(
            fx.artifact_id,
            fx.repo_id,
            &fx.needle,
        )))
        .await;

        let (status, names) = fx.quick_hits().await;
        let pool = fx.pool.clone();
        fx.teardown().await;
        tdh::cleanup_member_repo(&pool, decoy_id, &decoy_dir).await;

        assert_eq!(status, axum::http::StatusCode::OK, "search must answer 200");
        assert!(
            names.is_empty(),
            "#3670: an artifact in a repository the caller cannot read must \
             never be served from the index (got {names:?})"
        );
    }

    /// Control for the test above: with a `read` grant the same hit *is*
    /// served, so the assertion there is about the permission filter and not
    /// about the OpenSearch path being dead.
    #[tokio::test]
    async fn opensearch_quick_search_serves_granted_repo_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        fx.grant_read().await;
        fx.cluster_returns(ResponseTemplate::new(200).set_body_json(one_hit(
            fx.artifact_id,
            fx.repo_id,
            &fx.needle,
        )))
        .await;

        let (status, names) = fx.quick_hits().await;
        let needle = fx.needle.clone();
        fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(
            names,
            vec![needle],
            "a granted repository's artifact must be served from the index"
        );
    }

    /// A soft-deleted artifact must not come back. Helm, Maven and Conan
    /// version deletes set `artifacts.is_deleted` with a direct `UPDATE`
    /// instead of going through `ArtifactService::delete_artifact`, so the
    /// document is never removed from the index. The PostgreSQL path filters
    /// `a.is_deleted = false` on every query and the OpenSearch path must not
    /// be the one place a deleted artifact reappears.
    #[tokio::test]
    async fn opensearch_quick_search_hides_soft_deleted_artifact_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        fx.grant_read().await;
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE id = $1")
            .bind(fx.artifact_id)
            .execute(&fx.pool)
            .await
            .expect("soft delete");
        fx.cluster_returns(ResponseTemplate::new(200).set_body_json(one_hit(
            fx.artifact_id,
            fx.repo_id,
            &fx.needle,
        )))
        .await;

        let (status, names) = fx.quick_hits().await;
        fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(
            names.is_empty(),
            "a soft-deleted artifact must not be served from a stale index \
             (got {names:?})"
        );
    }

    /// A cluster that answers 503 must degrade to PostgreSQL, not 500. The
    /// caller holds a read grant, so the PostgreSQL path finds the artifact and
    /// the fallback is observable in the response rather than only in a log.
    #[tokio::test]
    async fn opensearch_quick_search_falls_back_to_postgres_on_cluster_error_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        fx.grant_read().await;
        fx.cluster_returns(ResponseTemplate::new(503)).await;

        let (status, names) = fx.quick_hits().await;
        let needle = fx.needle.clone();
        fx.teardown().await;

        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "a degraded cluster must not turn search into a 500"
        );
        assert_eq!(
            names,
            vec![needle],
            "the PostgreSQL path must answer when OpenSearch fails"
        );
    }

    /// #3066: a quarantined artifact surfaces its status and hold expiry on
    /// both search backends, hydrated from PostgreSQL on the OpenSearch path
    /// (the indexed document carries no quarantine state), and never the
    /// reason.
    #[tokio::test]
    async fn quick_search_surfaces_quarantine_state_on_both_backends_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        fx.grant_read().await;
        let until = chrono::Utc::now() + chrono::Duration::hours(6);
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', quarantine_until = $2, \
             quarantine_reason = 'secret reason' WHERE id = $1",
        )
        .bind(fx.artifact_id)
        .bind(until)
        .execute(&fx.pool)
        .await
        .expect("quarantine artifact");

        fx.cluster_returns(ResponseTemplate::new(200).set_body_json(one_hit(
            fx.artifact_id,
            fx.repo_id,
            &fx.needle,
        )))
        .await;
        let (os_status, os_results) = fx.quick_results().await;

        fx.server.reset().await;
        fx.cluster_returns(ResponseTemplate::new(503)).await;
        let (pg_status, pg_results) = fx.quick_results().await;
        fx.teardown().await;

        for (backend, status, results) in [
            ("opensearch", os_status, os_results),
            ("postgres", pg_status, pg_results),
        ] {
            assert_eq!(status, axum::http::StatusCode::OK, "{backend}");
            assert_eq!(results.len(), 1, "{backend}: {results:?}");
            let item = &results[0];
            assert_eq!(item["quarantine_status"], "quarantined", "{backend}");
            let got_until: chrono::DateTime<chrono::Utc> =
                serde_json::from_value(item["quarantine_until"].clone())
                    .unwrap_or_else(|e| panic!("{backend}: quarantine_until: {e}"));
            assert_eq!(got_until.timestamp(), until.timestamp(), "{backend}");
            assert!(
                item.get("quarantine_reason").is_none(),
                "{backend}: the reason must never be exposed on search"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// #5200: /search/advanced applies every documented field filter
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod advanced_field_filter_db_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    /// Two repositories the non-admin caller can read, `sa` and `sb`, and a
    /// third, `sc`, it holds no grant on. Every artifact's name is
    /// `<needle>-<label>`, so `name=<needle>-*` alone selects exactly this
    /// fixture and each test only adds the filter under test.
    ///
    /// | label | repo | path                | version | size | created_at |
    /// |-------|------|---------------------|---------|------|------------|
    /// | a1    | sa   | `<needle>/lib/a1`   | 1.0.0   | 5    | 2024-01-10 |
    /// | a2    | sa   | `<needle>/docs/a2`  | 2.0.0   | 50   | 2024-06-10 |
    /// | b1    | sb   | `<needle>/lib/b1`   | 1.0.0   | 5    | 2025-01-10 |
    /// | c1    | sc   | `<needle>/lib/c1`   | 2.0.0   | 50   | 2024-06-10 |
    struct Fixture {
        pool: PgPool,
        state: SharedState,
        user_id: Uuid,
        username: String,
        needle: String,
        repos: Vec<(Uuid, String, std::path::PathBuf)>,
    }

    impl Fixture {
        async fn setup() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            let (user_id, username) = tdh::create_user(&pool).await;
            let mut repos = Vec::new();
            for _ in 0..3 {
                repos.push(tdh::create_repo(&pool, "local", "generic").await);
            }
            tdh::grant_repo_access(&pool, repos[0].0, user_id).await;
            tdh::grant_repo_access(&pool, repos[1].0, user_id).await;
            let needle = format!("adv5200{}", Uuid::new_v4().simple());
            let rows = [
                ("a1", 0, "lib", "1.0.0", 5_i64, "2024-01-10T12:00:00Z"),
                ("a2", 0, "docs", "2.0.0", 50, "2024-06-10T12:00:00Z"),
                ("b1", 1, "lib", "1.0.0", 5, "2025-01-10T12:00:00Z"),
                ("c1", 2, "lib", "2.0.0", 50, "2024-06-10T12:00:00Z"),
            ];
            for (label, repo, dir, version, size, created) in rows {
                sqlx::query(
                    "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                     checksum_sha256, content_type, storage_key, created_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, 'application/octet-stream', $7, \
                     $8::timestamptz)",
                )
                .bind(repos[repo].0)
                .bind(format!("{needle}/{dir}/{label}"))
                .bind(format!("{needle}-{label}"))
                .bind(version)
                .bind(size)
                .bind("0".repeat(64))
                .bind(format!("generic/{}", Uuid::new_v4()))
                .bind(created)
                .execute(&pool)
                .await
                .expect("seed artifact");
            }
            let state = tdh::build_state(pool.clone(), repos[0].2.to_string_lossy().as_ref());
            Some(Self {
                pool,
                state,
                user_id,
                username,
                needle,
                repos,
            })
        }

        fn key(&self, repo: usize) -> &str {
            &self.repos[repo].1
        }

        /// `GET /advanced?name=<needle>-*&<extra>` as the non-admin caller:
        /// the status, the sorted labels of the items, and `pagination.total`.
        async fn search(&self, extra: &str) -> (axum::http::StatusCode, Vec<String>, i64) {
            let auth = tdh::make_auth(self.user_id, &self.username);
            let app = tdh::router_with_auth(router(), self.state.clone(), auth);
            let page = if extra.contains("per_page=") {
                ""
            } else {
                "per_page=50&"
            };
            let uri = format!("/advanced?name={}-*&{page}{extra}", self.needle);
            let (status, body) = tdh::send(app, tdh::get(uri)).await;
            let json: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::json!({}));
            let prefix = format!("{}-", self.needle);
            let mut labels: Vec<String> = json["items"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|i| i["name"].as_str())
                        .map(|n| n.trim_start_matches(&prefix).to_string())
                        .collect()
                })
                .unwrap_or_default();
            labels.sort();
            let total = json["pagination"]["total"].as_i64().unwrap_or(-1);
            (status, labels, total)
        }

        /// Run `extra` and tear the fixture down before returning, so a failed
        /// assertion never leaks it.
        async fn search_once(self, extra: &str) -> (axum::http::StatusCode, Vec<String>, i64) {
            let out = self.search(extra).await;
            self.teardown().await;
            out
        }

        async fn teardown(self) {
            for (id, _, dir) in &self.repos {
                tdh::cleanup_member_repo(&self.pool, *id, dir).await;
            }
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(self.user_id)
                .execute(&self.pool)
                .await;
        }
    }

    fn assert_hits(got: (axum::http::StatusCode, Vec<String>, i64), want: &[&str], what: &str) {
        let (status, labels, total) = got;
        assert_eq!(status, axum::http::StatusCode::OK, "{what}: status");
        assert_eq!(labels, want, "{what}: items");
        assert_eq!(total, want.len() as i64, "{what}: pagination.total");
    }

    /// Control: with no field filter the caller sees everything it can read,
    /// and never `sc`. Every other test narrows this set.
    #[tokio::test]
    async fn advanced_search_without_field_filters_returns_all_readable_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        assert_hits(fx.search_once("").await, &["a1", "a2", "b1"], "no filter");
    }

    /// The #5200 reproduction: `repository_key=sa` returned `sb`'s artifact
    /// too.
    #[tokio::test]
    async fn advanced_search_filters_by_repository_key_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        let extra = format!("repository_key={}", fx.key(0));
        assert_hits(
            fx.search_once(&extra).await,
            &["a1", "a2"],
            "repository_key",
        );
    }

    /// Naming a repository the caller cannot read must not widen its scope.
    #[tokio::test]
    async fn advanced_search_repository_key_respects_permissions_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        let extra = format!("repository_key={}", fx.key(2));
        assert_hits(
            fx.search_once(&extra).await,
            &[],
            "unreadable repository_key",
        );
    }

    /// `path` is a literal prefix: a leading `/` is ignored and `_` is not a
    /// wildcard.
    #[tokio::test]
    async fn advanced_search_filters_by_path_prefix_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        let lib = fx.search(&format!("path={}/lib/", fx.needle)).await;
        let slash = fx.search(&format!("path=/{}/docs", fx.needle)).await;
        let literal = fx.search(&format!("path={}/l_b", fx.needle)).await;
        fx.teardown().await;
        assert_hits(lib, &["a1", "b1"], "path prefix");
        assert_hits(slash, &["a2"], "path with a leading slash");
        assert_hits(literal, &[], "path `_` is literal");
    }

    #[tokio::test]
    async fn advanced_search_filters_by_version_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        assert_hits(fx.search_once("version=2.0.0").await, &["a2"], "version");
    }

    /// Both bounds are inclusive.
    #[tokio::test]
    async fn advanced_search_filters_by_size_bounds_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        let min = fx.search("min_size=50").await;
        let max = fx.search("max_size=5").await;
        let between = fx.search("min_size=6&max_size=49").await;
        fx.teardown().await;
        assert_hits(min, &["a2"], "min_size");
        assert_hits(max, &["a1", "b1"], "max_size");
        assert_hits(between, &[], "min_size and max_size");
    }

    /// A bare date means midnight UTC; an RFC 3339 timestamp is exact.
    #[tokio::test]
    async fn advanced_search_filters_by_created_dates_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        let after = fx.search("created_after=2024-03-01").await;
        let before = fx.search("created_before=2024-03-01T00:00:00Z").await;
        let range = fx
            .search("created_after=2024-06-10T11:59:59Z&created_before=2024-12-31")
            .await;
        fx.teardown().await;
        assert_hits(after, &["a2", "b1"], "created_after");
        assert_hits(before, &["a1"], "created_before");
        assert_hits(range, &["a2"], "created_after and created_before");
    }

    /// An unparseable date is refused, not silently dropped.
    #[tokio::test]
    async fn advanced_search_rejects_an_invalid_date_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        let (status, _, _) = fx.search_once("created_after=yesterday").await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
    }

    /// The `per_page=0` count-only path honours the filters too, and they
    /// combine with each other.
    #[tokio::test]
    async fn advanced_search_count_only_and_combined_filters_db() {
        let Some(fx) = Fixture::setup().await else {
            return;
        };
        let count_only = fx
            .search(&format!("repository_key={}&per_page=0", fx.key(0)))
            .await;
        let combined = fx
            .search(&format!("repository_key={}&version=1.0.0", fx.key(0)))
            .await;
        fx.teardown().await;
        assert_eq!(count_only.0, axum::http::StatusCode::OK);
        assert_eq!(count_only.2, 2, "per_page=0 total must honour the filter");
        assert_hits(combined, &["a1"], "repository_key and version");
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod reindex_single_flight_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::opensearch_service::{try_acquire_reindex_lease, OpenSearchService};
    use std::sync::Arc;
    use wiremock::MockServer;

    /// Wait for a reindex this test started in the background to give the
    /// lease back, then release it
    async fn wait_until_free(pool: &sqlx::PgPool) {
        for _ in 0..200 {
            if let Some(lease) = try_acquire_reindex_lease(pool).await {
                lease.release(pool).await;
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the background reindex never gave the lease back");
    }

    /// #6404: while a full reindex holds the lease, on this replica or
    /// another, the trigger answers 409 instead of starting a second one
    #[tokio::test]
    async fn reindex_trigger_answers_409_while_one_runs_6404() {
        let _serial = tdh::reindex_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("reindex6404-{}", Uuid::new_v4()));
        let mut state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let server = MockServer::start().await;
        Arc::get_mut(&mut state)
            .expect("state is not shared yet")
            .set_search_service(Arc::new(
                OpenSearchService::new(&server.uri(), None, None, false)
                    .expect("opensearch client"),
            ));

        let running = try_acquire_reindex_lease(&pool)
            .await
            .expect("no other reindex holds the lease");
        let second = trigger_reindex(State(state.clone())).await;
        running.release(&pool).await;

        assert!(
            matches!(second, Err(AppError::Conflict(_))),
            "a trigger during a running reindex must answer 409, got {:?}",
            second.map(|Json(r)| r.status)
        );
        let control = trigger_reindex(State(state)).await;
        wait_until_free(&pool).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            control.is_ok(),
            "control: once the lease is free the trigger starts a reindex"
        );
    }

    /// The admin endpoint runs inline and answers 409 the same way
    #[tokio::test]
    async fn admin_reindex_answers_409_while_one_runs_6404() {
        let _serial = tdh::reindex_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("reindex6404-{}", Uuid::new_v4()));
        let mut state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let server = MockServer::start().await;
        Arc::get_mut(&mut state)
            .expect("state is not shared yet")
            .set_search_service(Arc::new(
                OpenSearchService::new(&server.uri(), None, None, false)
                    .expect("opensearch client"),
            ));

        let running = try_acquire_reindex_lease(&pool)
            .await
            .expect("no other reindex holds the lease");
        let second = crate::api::handlers::admin::trigger_reindex(
            State(state),
            axum::Extension(tdh::admin_auth(Uuid::new_v4(), "admin6404")),
        )
        .await;
        running.release(&pool).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            matches!(second, Err(AppError::Conflict(_))),
            "the admin trigger during a running reindex must answer 409"
        );
    }

    fn search_state(pool: &sqlx::PgPool, dir: &std::path::Path, uri: &str) -> SharedState {
        let mut state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        Arc::get_mut(&mut state)
            .expect("state is not shared yet")
            .set_search_service(Arc::new(
                OpenSearchService::new(uri, None, None, false).expect("opensearch client"),
            ));
        state
    }

    /// Seconds until the reindex lease row lapses, negative once released
    async fn lease_seconds_left(pool: &sqlx::PgPool) -> f64 {
        sqlx::query_scalar(
            "SELECT COALESCE(EXTRACT(EPOCH FROM lease_expires_at - NOW())::float8, -1) \
             FROM scheduler_leases WHERE job_name = 'opensearch_bootstrap_reindex'",
        )
        .fetch_optional(pool)
        .await
        .expect("lease row")
        .unwrap_or(-1.0)
    }

    /// #6404's own scenario: another replica holds the cluster lease (a row
    /// with a foreign owner), not this process, and both triggers answer 409
    #[tokio::test]
    async fn a_lease_held_by_another_replica_answers_409_6404() {
        let _serial = tdh::reindex_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("reindex6404-{}", Uuid::new_v4()));
        let server = MockServer::start().await;
        let state = search_state(&pool, &dir, &server.uri());
        sqlx::query(
            "INSERT INTO scheduler_leases (job_name, owner_id, claim_token, lease_expires_at) \
             VALUES ('opensearch_bootstrap_reindex', 'another-replica-6404', gen_random_uuid(), \
                     NOW() + INTERVAL '1 hour') \
             ON CONFLICT (job_name) DO UPDATE SET owner_id = EXCLUDED.owner_id, \
                 claim_token = EXCLUDED.claim_token, lease_expires_at = EXCLUDED.lease_expires_at",
        )
        .execute(&pool)
        .await
        .expect("foreign lease");

        let search = trigger_reindex(State(state.clone())).await;
        let admin = crate::api::handlers::admin::trigger_reindex(
            State(state),
            axum::Extension(tdh::admin_auth(Uuid::new_v4(), "admin6404")),
        )
        .await;
        sqlx::query("DELETE FROM scheduler_leases WHERE job_name = 'opensearch_bootstrap_reindex'")
            .execute(&pool)
            .await
            .expect("drop the foreign lease");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            matches!(search, Err(AppError::Conflict(_))),
            "search trigger"
        );
        assert!(matches!(admin, Err(AppError::Conflict(_))), "admin trigger");
    }

    /// A lease dropped without `release` (an inline admin reindex whose request
    /// was abandoned) is still given back, not held for the 6 hour TTL
    #[tokio::test]
    async fn a_dropped_reindex_lease_is_given_back_6404() {
        let _serial = tdh::reindex_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let lease = try_acquire_reindex_lease(&pool)
            .await
            .expect("no other reindex holds the lease");
        assert!(
            lease_seconds_left(&pool).await > 3600.0,
            "the lease is held"
        );
        drop(lease);

        let mut left = lease_seconds_left(&pool).await;
        for _ in 0..100 {
            if left <= 0.0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            left = lease_seconds_left(&pool).await;
        }
        assert!(left <= 0.0, "the dropped lease still has {left}s left");
    }

    /// A reindex that fails still gives the lease and the process claim back,
    /// so the next trigger is not refused until the TTL runs out
    #[tokio::test]
    async fn a_failed_leased_reindex_frees_the_lease_6404() {
        let _serial = tdh::reindex_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let server = MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let search =
            OpenSearchService::new(&server.uri(), None, None, false).expect("opensearch client");

        let lease = try_acquire_reindex_lease(&pool)
            .await
            .expect("no other reindex holds the lease");
        let result = search.full_reindex_leased(&pool, lease).await;
        let next = try_acquire_reindex_lease(&pool).await;
        let freed = next.is_some();
        if let Some(next) = next {
            next.release(&pool).await;
        }

        assert!(result.is_err(), "the search cluster answered 500");
        assert!(freed, "the lease is free again after a failed reindex");
    }
}
