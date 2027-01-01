//! Persisted proxy-cache catalog CRUD (#2218 accounting, #2270 visibility /
//! download counting).
//!
//! Proxy-cached objects deliberately carry NO `artifacts` row (#1280, which
//! fixed the #1278 doubled-prefix 500 on the filesystem backend). That left the
//! DB blind to proxy-cached bytes, so storage accounting, cache listing, and
//! download counting could not see them. This module owns the SEPARATE
//! `proxy_cache_artifacts` catalog table (migration 159) plus the sibling
//! `proxy_download_statistics` table (migration 160): a queryable index the
//! format-handler serve path never reads, so it cannot re-open #1278.
//!
//! The catalog row is upserted at sidecar-commit time inside
//! [`crate::services::proxy_service::CachePersister`] with the TRUE written
//! byte count + checksum, deleted on cache invalidation, and self-heals for
//! pre-existing objects via a best-effort lazy backfill on cache hit. The SQL
//! lives here (rather than inline in `proxy_service.rs`) so the near-duplicate
//! query bodies stay out of the jscpd Rust-duplication window and the write
//! path stays small.

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::models::repository::RepositoryFormat;

/// One catalog row's browsable fields (visibility seam for #2270 / PF-002).
#[derive(Debug, Clone)]
pub struct ProxyCacheEntry {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub path: String,
    pub storage_key: String,
    pub size_bytes: i64,
    pub checksum_sha256: Option<String>,
    pub content_type: Option<String>,
}

/// Upsert a catalog row at cache-write (sidecar-commit) time.
///
/// Keyed on `(repository_id, path)`: a re-cache of the same logical object
/// (a mutable index refreshed upstream, an overwrite) updates the size,
/// checksum, keys, content-type and upstream URL in place instead of drifting
/// into a duplicate row. `cached_at`/`last_accessed_at` are refreshed so the
/// row reflects the newest write. Best-effort at the call site: a failure here
/// must never fail the client's stream/response.
///
/// `quarantine_until` mirrors the sidecar's Package Age Policy hold (#3912):
/// it gives a held proxied object a releasable identity. A fresh cache write
/// re-evaluates the hold from the newest upstream response, so the conflict
/// arm also resets `quarantine_released_at` — an admin's release of the
/// PREVIOUS fetch must not silently release the new bytes.
///
/// Runtime-checked (not `sqlx::query!`) so the offline `.sqlx` cache is
/// untouched; the DB-backed tests in this module exercise the statement.
#[allow(clippy::too_many_arguments)]
pub async fn upsert(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
    storage_key: &str,
    metadata_key: &str,
    size_bytes: i64,
    checksum_sha256: Option<&str>,
    content_type: Option<&str>,
    upstream_url: Option<&str>,
    quarantine_until: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<()> {
    upsert_fill(
        db,
        repository_id,
        path,
        storage_key,
        metadata_key,
        size_bytes,
        checksum_sha256,
        content_type,
        upstream_url,
        quarantine_until,
        false,
    )
    .await
    .map(|_| ())
}

/// [`upsert_fill`]'s statement. `$11` turns off the commit's wait for the
/// WAL flush for this statement's own transaction (#5635).
const UPSERT_FILL_SQL: &str = r#"
        WITH sync AS MATERIALIZED (
            SELECT CASE WHEN $11 THEN set_config('synchronous_commit', 'off', true) END
        )
        INSERT INTO proxy_cache_artifacts
            (repository_id, path, storage_key, metadata_key, size_bytes,
             checksum_sha256, content_type, upstream_url, cached_at, last_accessed_at,
             quarantine_until)
        SELECT $1, $2, $3, $4, $5, $6, $7, $8, now(), now(), $9 FROM sync
        ON CONFLICT (repository_id, path) DO UPDATE SET
            storage_key      = EXCLUDED.storage_key,
            metadata_key     = EXCLUDED.metadata_key,
            size_bytes       = EXCLUDED.size_bytes,
            checksum_sha256  = EXCLUDED.checksum_sha256,
            content_type     = EXCLUDED.content_type,
            upstream_url     = EXCLUDED.upstream_url,
            cached_at        = now(),
            last_accessed_at = now(),
            revalidated_at    = NULL,
            revalidated_until = NULL,
            -- A new cache write is a new upstream evaluation: any earlier
            -- manual release applied to the previous bytes, not these. The
            -- exception (#5223) is a release made during THIS fill ($10).
            quarantine_until = CASE
                WHEN $10 AND proxy_cache_artifacts.quarantine_released_at IS NOT NULL
                THEN NULL ELSE EXCLUDED.quarantine_until END,
            quarantine_released_at = CASE
                WHEN $10 THEN proxy_cache_artifacts.quarantine_released_at
                ELSE NULL END
        RETURNING quarantine_released_at IS NOT NULL
        "#;

/// [`upsert`] for the commit of a fill that recorded its hold up front with
/// [`mark_hold_fetching`] (#5223).
///
/// With `keep_release` set, a release stamped on the row is kept instead of
/// reset: [`mark_hold_fetching`] cleared any earlier release when this fill
/// started, so a release on the row now was made against this fill, after
/// its `409` went out, and applies to the bytes being committed. The hold
/// column is then left cleared too. Without `keep_release` this is exactly
/// [`upsert`].
///
/// Returns whether the committed row reads released, so the caller can drop
/// the hold from the sidecar it has just written.
#[allow(clippy::too_many_arguments)]
pub async fn upsert_fill(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
    storage_key: &str,
    metadata_key: &str,
    size_bytes: i64,
    checksum_sha256: Option<&str>,
    content_type: Option<&str>,
    upstream_url: Option<&str>,
    quarantine_until: Option<chrono::DateTime<chrono::Utc>>,
    keep_release: bool,
) -> Result<bool> {
    // #4463: the fetched URL is built from the Remote's `upstream_url`, which
    // may embed `user:password@`. The column is only a record of where the
    // bytes came from, so it never needs the credentials.
    let upstream_url =
        upstream_url.map(|u| crate::services::proxy_service::strip_url_userinfo(u).0);
    // #5635: this write charges the repository's `repository_usage_ledger`
    // row (migration 182's trigger), and every fill into the same Remote
    // charges the same row. Committed synchronously, each fill held that row
    // lock through its own WAL flush, so concurrent fills queued one flush at
    // a time: 64 concurrent cold fills took 200 ms per upsert on average and
    // over 1 s at p99. The `sync` CTE turns off the commit's wait for the
    // flush for this statement's own (implicit) transaction only
    // (`set_config(..., true)`), so the lock is released as soon as the
    // commit is recorded and the queue drains at memory speed; still one
    // round trip. The ledger charge commits or is lost together with the
    // row. The cost: a database crash, or a failover to a standby, can lose
    // the rows of up to about 3 x `wal_writer_delay` of fills. A lost row
    // comes back only if its file is read again (the sidecar backfill);
    // until then its bytes are missing from quota, eviction and the periodic
    // re-scan. `PROXY_CACHE_CATALOG_SYNC_COMMIT` selects the behaviour.
    let released = sqlx::query_scalar::<_, bool>(UPSERT_FILL_SQL)
        .bind(repository_id)
        .bind(path)
        .bind(storage_key)
        .bind(metadata_key)
        .bind(size_bytes)
        .bind(checksum_sha256)
        .bind(content_type)
        .bind(upstream_url)
        .bind(quarantine_until)
        .bind(keep_release)
        .bind(!catalog_sync_commit())
        .fetch_one(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(released)
}

/// Record that upstream confirmed the bytes of the entry at `storage_key` as
/// of `revalidated_at`, fresh until `revalidated_until` (#7443), instead of
/// rewriting its sidecar. Only a row holding `checksum_sha256` is touched, so
/// the record never applies to other bytes. `refilled` is a refill that got
/// the bytes the cache holds: it also counts as a cache write for retention,
/// as the [`upsert`] it replaces did. Returns the rows updated, 0 when the
/// entry has no catalog row for these bytes and the caller must write the
/// sidecar.
pub async fn record_revalidation(
    db: &PgPool,
    storage_key: &str,
    metadata_key: &str,
    checksum_sha256: &str,
    revalidated_at: chrono::DateTime<chrono::Utc>,
    revalidated_until: chrono::DateTime<chrono::Utc>,
    refilled: bool,
) -> Result<u64> {
    let res = sqlx::query(
        r#"
        UPDATE proxy_cache_artifacts
           SET revalidated_at = $4,
               revalidated_until = $5,
               cached_at = CASE WHEN $6 THEN now() ELSE cached_at END,
               last_accessed_at = CASE WHEN $6 THEN now() ELSE last_accessed_at END
         WHERE storage_key = $1
           AND metadata_key = $2
           AND checksum_sha256 = $3
        "#,
    )
    .bind(storage_key)
    .bind(metadata_key)
    .bind(checksum_sha256)
    .bind(revalidated_at)
    .bind(revalidated_until)
    .bind(refilled)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(res.rows_affected())
}

/// The `(revalidated_at, revalidated_until)` [`record_revalidation`] stored
/// for the entry at `storage_key` holding `checksum_sha256`, if any.
pub async fn find_revalidation(
    db: &PgPool,
    storage_key: &str,
    metadata_key: &str,
    checksum_sha256: &str,
) -> Result<Option<(chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)>> {
    sqlx::query_as(
        r#"
        SELECT revalidated_at, revalidated_until
          FROM proxy_cache_artifacts
         WHERE storage_key = $1
           AND metadata_key = $2
           AND checksum_sha256 = $3
           AND revalidated_at IS NOT NULL
           AND revalidated_until IS NOT NULL
         ORDER BY revalidated_at DESC
         LIMIT 1
        "#,
    )
    .bind(storage_key)
    .bind(metadata_key)
    .bind(checksum_sha256)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// The checksum the catalog row of the entry at `storage_key` records, the
/// cheap first test of whether a refill brought the bytes already cached.
pub async fn committed_checksum(
    db: &PgPool,
    storage_key: &str,
    metadata_key: &str,
) -> Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT checksum_sha256 FROM proxy_cache_artifacts \
         WHERE storage_key = $1 AND metadata_key = $2 AND checksum_sha256 IS NOT NULL LIMIT 1",
    )
    .bind(storage_key)
    .bind(metadata_key)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// Record that upstream answered another 404 for the negative-cache marker at
/// `metadata_key` as of `renewed_at`, negative until `negative_until`
/// (#7443), instead of rewriting the marker. Markers have no catalog row,
/// hence the separate table.
pub async fn record_negative_renewal(
    db: &PgPool,
    metadata_key: &str,
    repository_id: Uuid,
    renewed_at: chrono::DateTime<chrono::Utc>,
    negative_until: chrono::DateTime<chrono::Utc>,
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO proxy_cache_negative_renewals
            (metadata_key, repository_id, renewed_at, negative_until)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (metadata_key) DO UPDATE SET
            repository_id = EXCLUDED.repository_id,
            renewed_at = EXCLUDED.renewed_at,
            negative_until = EXCLUDED.negative_until
        "#,
    )
    .bind(metadata_key)
    .bind(repository_id)
    .bind(renewed_at)
    .bind(negative_until)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

/// The `(renewed_at, negative_until)` [`record_negative_renewal`] stored for
/// the marker at `metadata_key`, if any.
pub async fn find_negative_renewal(
    db: &PgPool,
    metadata_key: &str,
) -> Result<Option<(chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)>> {
    sqlx::query_as(
        "SELECT renewed_at, negative_until FROM proxy_cache_negative_renewals \
         WHERE metadata_key = $1",
    )
    .bind(metadata_key)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// Delete up to `batch_size` negative renewals whose window has passed. Such a
/// row changes nothing a read decides: the marker it extended is expired
/// either way. Returns the rows deleted.
pub async fn sweep_expired_negative_renewals(db: &PgPool, batch_size: i64) -> Result<u64> {
    let res = sqlx::query(
        "DELETE FROM proxy_cache_negative_renewals WHERE metadata_key = ANY (ARRAY( \
           SELECT metadata_key FROM proxy_cache_negative_renewals \
            WHERE negative_until < now() ORDER BY negative_until LIMIT $1)) \
           AND negative_until < now()",
    )
    .bind(batch_size)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(res.rows_affected())
}

/// The default of `PROXY_CACHE_CATALOG_SYNC_COMMIT` when it is unset or not
/// a recognised boolean (#5635). Flipping the default is this one line.
pub const CATALOG_SYNC_COMMIT_DEFAULT: bool = false;

/// Whether [`upsert_fill`] commits synchronously
/// (`PROXY_CACHE_CATALOG_SYNC_COMMIT`, default [`CATALOG_SYNC_COMMIT_DEFAULT`];
/// #5635). Read once.
pub fn catalog_sync_commit() -> bool {
    static SYNC: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        parse_catalog_sync_commit(
            std::env::var("PROXY_CACHE_CATALOG_SYNC_COMMIT")
                .ok()
                .as_deref(),
        )
    });
    *SYNC
}

fn parse_catalog_sync_commit(value: Option<&str>) -> bool {
    match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("true" | "1" | "yes" | "on") => true,
        Some("false" | "0" | "no" | "off") => false,
        _ => CATALOG_SYNC_COMMIT_DEFAULT,
    }
}

/// Record a held fill's catalog row BEFORE its `409` is answered (#5223).
///
/// The streaming leader refuses a download under a Package Age Policy hold
/// straight away and finishes the fetch in the background; the authoritative
/// row is only written by the tee's commit. Without this row the release
/// endpoint, which reads the catalog, answered 404 for the whole fetch.
///
/// Inserts a placeholder (`size_bytes = 0`, `checksum_sha256 IS NULL`, the
/// same shape [`record_proxy_download`] uses) carrying the hold, so the path
/// is releasable at once. On conflict the body fields are left alone and:
///
/// * an authoritative row (earlier bytes) takes the new hold and loses any
///   earlier release, as the commit's [`upsert`] would: a new fetch is a new
///   upstream evaluation;
/// * a placeholder row is another fill of this path still in flight; a
///   release already made against it is kept, so this fill does not undo it.
///
/// The commit then calls [`upsert_fill`] with `keep_release`. Returns whether
/// the row reads released afterwards: a release already made against another
/// fill of this path still in flight, which this fill must honour instead of
/// refusing the download again (#6043).
pub async fn mark_hold_fetching(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
    storage_key: &str,
    metadata_key: &str,
    quarantine_until: chrono::DateTime<chrono::Utc>,
) -> Result<bool> {
    sqlx::query_scalar::<_, bool>(
        r#"
        INSERT INTO proxy_cache_artifacts
            (repository_id, path, storage_key, metadata_key, size_bytes,
             cached_at, last_accessed_at, quarantine_until)
        VALUES ($1, $2, $3, $4, 0, now(), now(), $5)
        ON CONFLICT (repository_id, path) DO UPDATE SET
            quarantine_until = CASE
                WHEN proxy_cache_artifacts.size_bytes = 0
                 AND proxy_cache_artifacts.checksum_sha256 IS NULL
                 AND proxy_cache_artifacts.quarantine_released_at IS NOT NULL
                THEN proxy_cache_artifacts.quarantine_until
                ELSE EXCLUDED.quarantine_until END,
            quarantine_released_at = CASE
                WHEN proxy_cache_artifacts.size_bytes = 0
                 AND proxy_cache_artifacts.checksum_sha256 IS NULL
                THEN proxy_cache_artifacts.quarantine_released_at
                ELSE NULL END,
            last_accessed_at = now()
        RETURNING quarantine_released_at IS NOT NULL
        "#,
    )
    .bind(repository_id)
    .bind(path)
    .bind(storage_key)
    .bind(metadata_key)
    .bind(quarantine_until)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// True when a stored catalog row is the transient placeholder
/// [`record_proxy_download`] inserts on the request path (`size_bytes = 0`,
/// `checksum_sha256 IS NULL`) rather than an authoritative row written by the
/// tee's [`upsert`].
///
/// Pure mirror of the `ON CONFLICT` guard in [`backfill_from_sidecar`], kept in
/// Rust so the placeholder definition has one testable statement and cannot
/// drift from the SQL that applies it.
///
/// Both conditions are required. A genuinely cached zero-byte object still
/// carries its checksum, so it is never mistaken for a placeholder — and even
/// if it were, the sidecar would repair it to the same `size_bytes = 0`.
pub fn is_placeholder_catalog_row(size_bytes: i64, checksum_sha256: Option<&str>) -> bool {
    size_bytes == 0 && checksum_sha256.is_none()
}

/// SQL twin of [`is_placeholder_catalog_row`], negated: true for a catalog row
/// that names a cached object (#6580). A placeholder lives while its fill is in
/// flight, and one left by a fill that never committed stays until
/// [`drop_unfilled_placeholder`] or [`sweep_unfilled_placeholders`] removes it
/// (#6648), so the storage figures and the listings of cached objects skip it
/// with this one predicate. `not_placeholder_sql!()` reads the bare columns,
/// `not_placeholder_sql!("p.")` those of alias `p`
macro_rules! not_placeholder_sql {
    () => {
        "NOT (size_bytes = 0 AND checksum_sha256 IS NULL)"
    };
    ($prefix:literal) => {
        concat!(
            "NOT (",
            $prefix,
            "size_bytes = 0 AND ",
            $prefix,
            "checksum_sha256 IS NULL)"
        )
    };
}
pub(crate) use not_placeholder_sql;

/// Lazy backfill for a pre-existing, un-cataloged cached object discovered on a
/// cache HIT.
///
/// Inserts the row when absent. When a row already exists the conflict arm
/// **repairs it if it is still a placeholder** (#3305) and otherwise leaves the
/// authoritative body fields untouched, bumping `last_accessed_at` (which
/// doubles as the PF-002 lifecycle seam). Nothing is written when the row is
/// already complete and was accessed within the last hour (#7571): a GET's
/// [`record_proxy_download`] has bumped that row itself, and the second write
/// only made the two wait on each other's row lock. The bump stays for hits
/// that record no download (a HEAD), whose `last_accessed_at` is therefore
/// accurate to the hour. Fire-and-forget from the serve
/// path — never blocks the response, and safely skippable (the bounded limiter
/// added in #3289 drops these under saturation; the next hit retries).
///
/// # Why the conflict arm has to repair (#3305)
///
/// `record_proxy_download` is awaited *inline on the request* and ensures a
/// catalog row for `(repository_id, path)` so the first serve counts (#2537),
/// inserting a placeholder with `size_bytes = 0` and a NULL checksum. The
/// backfill runs detached and therefore normally *loses* that race. While the
/// conflict arm only touched `last_accessed_at`, the losing backfill returned
/// without ever writing the real size / checksum / content type, and nothing
/// else repaired the row — so the #2218 / #2270 self-healing this function
/// exists for was inert for exactly the pre-catalog entries it targets, and
/// storage accounting read zeros for them.
///
/// Since the placeholder insert is on the request path, the backfill is by
/// definition almost always an UPDATE; the conflict arm is the path that
/// matters. Repair is scoped by [`is_placeholder_catalog_row`] so a genuinely
/// populated row is never overwritten by a stale sidecar guess — the original
/// no-clobber contract still holds for every authoritative row.
#[allow(clippy::too_many_arguments)]
pub async fn backfill_from_sidecar(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
    storage_key: &str,
    metadata_key: &str,
    size_bytes: i64,
    checksum_sha256: Option<&str>,
    content_type: Option<&str>,
    quarantine_until: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<()> {
    // A plain read: a conditional `ON CONFLICT DO UPDATE ... WHERE` would still
    // lock the row, which is a write of its own.
    let up_to_date: bool = sqlx::query_scalar(concat!(
        "SELECT EXISTS (SELECT 1 FROM proxy_cache_artifacts \
          WHERE repository_id = $1 AND path = $2 \
            AND last_accessed_at > now() - INTERVAL '1 hour' AND ",
        not_placeholder_sql!(),
        ")"
    ))
    .bind(repository_id)
    .bind(path)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if up_to_date {
        return Ok(());
    }
    backfill_from_sidecar_returning(
        db,
        repository_id,
        path,
        storage_key,
        metadata_key,
        size_bytes,
        checksum_sha256,
        content_type,
        quarantine_until,
    )
    .await
    .map(|_| ())
}

/// The row [`backfill_from_sidecar_returning`] left in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackfilledRow {
    pub id: Uuid,
    pub cached_at: chrono::DateTime<chrono::Utc>,
    /// Whether this call inserted the row (rather than meeting one).
    pub inserted: bool,
}

/// [`backfill_from_sidecar`] reporting the row it left in place, for the
/// re-catalog sweep (#6429), which has to know whether it created the row so
/// it can take it back if the entry is purged under it.
#[allow(clippy::too_many_arguments)]
pub async fn backfill_from_sidecar_returning(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
    storage_key: &str,
    metadata_key: &str,
    size_bytes: i64,
    checksum_sha256: Option<&str>,
    content_type: Option<&str>,
    quarantine_until: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<BackfilledRow> {
    // Runtime-checked (not `sqlx::query!`) so the offline `.sqlx` cache is
    // untouched; the DB-backed tests in this module exercise the statement.
    //
    // `quarantine_until` follows the placeholder guard like the other body
    // fields (#3912): a placeholder gets the sidecar's hold, an authoritative
    // row keeps what the commit wrote, and a manual release
    // (`quarantine_released_at`) is never clobbered by a backfill.
    let (id, cached_at, inserted) =
        sqlx::query_as::<_, (Uuid, chrono::DateTime<chrono::Utc>, bool)>(
            r#"
        INSERT INTO proxy_cache_artifacts
            (repository_id, path, storage_key, metadata_key, size_bytes,
             checksum_sha256, content_type, cached_at, last_accessed_at,
             quarantine_until)
        VALUES ($1, $2, $3, $4, $5, $6, $7, now(), now(), $8)
        ON CONFLICT (repository_id, path) DO UPDATE SET
            storage_key = CASE
                WHEN proxy_cache_artifacts.size_bytes = 0
                 AND proxy_cache_artifacts.checksum_sha256 IS NULL
                THEN EXCLUDED.storage_key ELSE proxy_cache_artifacts.storage_key END,
            metadata_key = CASE
                WHEN proxy_cache_artifacts.size_bytes = 0
                 AND proxy_cache_artifacts.checksum_sha256 IS NULL
                THEN EXCLUDED.metadata_key ELSE proxy_cache_artifacts.metadata_key END,
            size_bytes = CASE
                WHEN proxy_cache_artifacts.size_bytes = 0
                 AND proxy_cache_artifacts.checksum_sha256 IS NULL
                THEN EXCLUDED.size_bytes ELSE proxy_cache_artifacts.size_bytes END,
            content_type = CASE
                WHEN proxy_cache_artifacts.size_bytes = 0
                 AND proxy_cache_artifacts.checksum_sha256 IS NULL
                THEN EXCLUDED.content_type ELSE proxy_cache_artifacts.content_type END,
            quarantine_until = CASE
                WHEN proxy_cache_artifacts.size_bytes = 0
                 AND proxy_cache_artifacts.checksum_sha256 IS NULL
                THEN EXCLUDED.quarantine_until ELSE proxy_cache_artifacts.quarantine_until END,
            -- Assigned LAST: the guard reads the stored checksum, and an
            -- UPDATE SET list evaluates every right-hand side against the OLD
            -- row, so ordering is presentational only. Kept last regardless so
            -- the guard column is visibly the one being replaced.
            checksum_sha256 = CASE
                WHEN proxy_cache_artifacts.size_bytes = 0
                 AND proxy_cache_artifacts.checksum_sha256 IS NULL
                THEN EXCLUDED.checksum_sha256 ELSE proxy_cache_artifacts.checksum_sha256 END,
            last_accessed_at = now()
        RETURNING id, cached_at, (xmax = 0)
        "#,
        )
        .bind(repository_id)
        .bind(path)
        .bind(storage_key)
        .bind(metadata_key)
        .bind(size_bytes)
        .bind(checksum_sha256)
        .bind(content_type)
        .bind(quarantine_until)
        .fetch_one(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(BackfilledRow {
        id,
        cached_at,
        inserted,
    })
}

/// Delete a row the re-catalog sweep inserted (#6429) when the entry it
/// described was purged while it was being written. Guarded on `id` and
/// `cached_at`, so a fill that has rewritten the row since keeps it.
pub async fn delete_backfilled(db: &PgPool, row: &BackfilledRow) -> Result<u64> {
    let res = sqlx::query("DELETE FROM proxy_cache_artifacts WHERE id = $1 AND cached_at = $2")
        .bind(row.id)
        .bind(row.cached_at)
        .execute(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(res.rows_affected())
}

/// Delete the catalog row for a purged cache entry, keyed on the physical
/// content storage key (`proxy-cache/<repo>/<path>/__content__`). Wired into
/// the `invalidate_cache*` paths so accounting does not drift when an entry is
/// evicted. Repo deletion is handled by `ON DELETE CASCADE`.
pub async fn delete_by_key(db: &PgPool, storage_key: &str) -> Result<u64> {
    let res = sqlx::query!(
        "DELETE FROM proxy_cache_artifacts WHERE storage_key = $1",
        storage_key
    )
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(res.rows_affected())
}

/// Sum of cataloged proxy-cache bytes for one repository (#2218). The
/// accounting queries in `repositories.rs` / `repository_service.rs` inline the
/// equivalent UNION so hosted + proxy bytes come back in a single round trip;
/// this stand-alone helper backs the module's unit tests and any single-repo
/// caller that only needs the proxy figure.
pub async fn sum_by_repo(db: &PgPool, repository_id: Uuid) -> Result<i64> {
    let sum = sqlx::query_scalar!(
        r#"
        SELECT COALESCE(SUM(size_bytes), 0)::BIGINT AS "sum!"
        FROM proxy_cache_artifacts
        WHERE repository_id = $1
        "#,
        repository_id
    )
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(sum)
}

// ---------------------------------------------------------------------------
// Cached INDEX responses vs cached ARTIFACTS
// ---------------------------------------------------------------------------
//
// A pull-through cache stores the upstream INDEX responses next to the package
// files, in the same table and with the same shape:
//
//     simple/idna/                           text/html              26281
//     simple/idna/idna-3.18-py3-none-any.whl binary/octet-stream    65455
//
// The `simple/<pkg>/` row is a cached HTML index page, not an artifact. Left
// unfiltered it renders in the artifact listing with an EMPTY name column, and
// -- worse -- it counts as an unscanned item in the proxy scan summary, where
// it is a permanent false positive: an HTML index has no package inventory, so
// no scan can ever clear it and the operator is shown an "unknown" status with
// no available remedy.
//
// These rows are NOT deleted and caching them is not changed: they are real
// cache entries occupying real bytes, so storage accounting
// ([`sum_by_repo`] and the repository usage rollups) deliberately still counts
// them. Only their PRESENTATION as artifacts and their inclusion in scan counts
// is wrong.
//
// CONSEQUENCE, and it is the correct trade: a repository's storage total no
// longer reconciles with the sum of its listed artifacts' sizes. The listing
// answers "what packages are cached here", storage answers "what bytes are on
// disk", and index responses are bytes that are not packages. Any future
// reconciliation check between the two must account for index rows rather than
// "fixing" this filter.
//
// The definition lives HERE, once, and is consumed by both the artifact listing
// ([`browse_page`] / [`browse_count`]) and every proxy-scan query in
// `api::handlers::security`. Two copies would drift and the two views would
// disagree again, which is the bug this exists to prevent --
// `cached_index_sql_and_rust_agree` pins the SQL and Rust forms to each other.

/// Basename of the PEP 691 JSON index response. Its HTML sibling has no
/// basename of its own -- the upstream URL ends in `/`, so the cached path
/// does too, which is the other half of [`is_cached_index_path`].
pub const CACHED_INDEX_BASENAME: &str = "index.v1+json";

/// True when `path` names a cached upstream index/metadata response rather
/// than a package artifact.
///
/// Deliberately narrow. It matches a trailing `/` and an EXACT basename, never
/// a substring: `simple/index/index-1.0.whl` and `pkg/my-index.v1+json` are
/// real artifacts and must keep listing and scanning normally.
pub fn is_cached_index_path(path: &str) -> bool {
    path.ends_with('/') || path.rsplit('/').next() == Some(CACHED_INDEX_BASENAME)
}

/// The SQL form of [`is_cached_index_path`], for `path_column` (pass a
/// qualified `alias.path` when the query joins). Interpolated rather than
/// bound because it is composed into projections shared across several
/// queries; [`CACHED_INDEX_BASENAME`] is a compile-time constant containing no
/// quote or `LIKE` metacharacter, which `cached_index_basename_is_sql_safe`
/// enforces.
pub fn cached_index_sql(path_column: &str) -> String {
    format!(
        "({c} LIKE '%/' OR {c} = '{b}' OR {c} LIKE '%/{b}')",
        c = path_column,
        b = CACHED_INDEX_BASENAME
    )
}

/// Negation of [`cached_index_sql`], i.e. "this row is a real artifact".
pub fn not_cached_index_sql(path_column: &str) -> String {
    format!("NOT {}", cached_index_sql(path_column))
}

/// Whether a repository of `format` caches package metadata under the bare
/// package name (#4305). The npm handler (npm, yarn, pnpm, bower) caches each
/// packument at `name` or `@scope/name` and every tarball at
/// `<name>/-/<file>`, the registry's tarball layout, so for these formats a
/// cached path with no `/-/` segment is a packument, not a package.
fn caches_packuments(format: &RepositoryFormat) -> bool {
    format.handler_key() == "npm"
}

/// [`is_cached_index_path`] for a repository of `format`: also true for a
/// cached npm packument (#4305). A packument listed as an artifact could be
/// downloaded and invalidated like a package, while deleting it answered
/// "Artifact not found".
pub fn is_cached_metadata_path(format: &RepositoryFormat, path: &str) -> bool {
    is_cached_index_path(path) || (caches_packuments(format) && !path.contains("/-/"))
}

/// The SQL form of "this row is a real artifact" for a repository of
/// `format`: [`not_cached_index_sql`], and for the npm family also a tarball
/// path (`/-/` segment, #4305). `-` and `/` are not `LIKE` metacharacters.
pub fn not_cached_metadata_sql(format: &RepositoryFormat, path_column: &str) -> String {
    let not_index = not_cached_index_sql(path_column);
    if caches_packuments(format) {
        format!("({not_index} AND {path_column} LIKE '%/-/%')")
    } else {
        not_index
    }
}

/// The `repository_format` labels [`caches_packuments`] holds for: the value
/// to bind to `labels_param` of [`not_cached_metadata_sql_by_format`].
pub fn packument_format_labels() -> Vec<&'static str> {
    RepositoryFormat::ALL
        .iter()
        .filter(|f| caches_packuments(f))
        .map(|f| f.as_key())
        .collect()
}

/// [`not_cached_metadata_sql`] for a statement spanning formats: the format is
/// `format_column`, compared with the `text[]` placeholder `labels_param`,
/// bound to [`packument_format_labels`].
pub fn not_cached_metadata_sql_by_format(
    path_column: &str,
    format_column: &str,
    labels_param: &str,
) -> String {
    format!(
        "({not_index} AND ({path_column} LIKE '%/-/%' OR NOT {format_column} = ANY({labels_param})))",
        not_index = not_cached_index_sql(path_column),
    )
}

/// One catalog row as surfaced by the remote-repository browse listing
/// (PF-002 / #2519). Unlike [`ProxyCacheEntry`] this carries `cached_at`, so
/// the listing can render the cache timestamp without reading the storage
/// sidecar for each page item.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProxyCacheBrowseRow {
    pub path: String,
    pub size_bytes: i64,
    pub checksum_sha256: Option<String>,
    pub content_type: Option<String>,
    pub cached_at: chrono::DateTime<chrono::Utc>,
}

/// Whether ANY catalog row exists for the repository. O(1) via the
/// `(repository_id, path)` unique index. The browse listing uses this to
/// decide between catalog-backed keyset paging (PF-002 / #2519) and the
/// legacy storage-prefix reconstruction for pre-catalog caches that have no
/// rows yet.
pub async fn has_rows(db: &PgPool, repository_id: Uuid) -> Result<bool> {
    let exists = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM proxy_cache_artifacts WHERE repository_id = $1
        ) AS "exists!"
        "#,
        repository_id
    )
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(exists)
}

/// One keyset page of the remote-repository browse listing (PF-002 / #2519),
/// ordered by `path` and examining O(page) rows via the `(repository_id,
/// path)` unique index — never the whole cached set.
///
/// `prefix_like` / `q_like` are complete, pre-escaped `LIKE` patterns (the
/// caller appends/wraps `%` around `escape_like_literal` output) matched
/// under `ESCAPE '\'`; `q_like` matches case-insensitively (`ILIKE`),
/// mirroring the legacy in-memory substring filter. `after_path` is the last
/// path of the previous page (exclusive keyset bound); `offset` supports the
/// legacy `page=N` addressing when no cursor is supplied (pass 0 with a
/// cursor). The caller passes `limit = per_page + 1` and uses the extra row
/// as the authoritative `has_more` signal (#2520 pattern).
///
/// Cached index responses ([`is_cached_metadata_path`]: index pages, and for
/// the npm family packuments, #4305) are excluded: they are cache entries,
/// not artifacts, and listing them produced rows with an empty name (or, for
/// a packument, a "package" that could not be deleted). They remain in the
/// table and in storage accounting. Placeholders are skipped as well
/// ([`not_placeholder_sql!`], #6580): they name no cached object.
#[allow(clippy::too_many_arguments)]
pub async fn browse_page(
    db: &PgPool,
    repository_id: Uuid,
    format: &RepositoryFormat,
    prefix_like: Option<&str>,
    q_like: Option<&str>,
    after_path: Option<&str>,
    offset: i64,
    limit: i64,
) -> Result<Vec<ProxyCacheBrowseRow>> {
    // Composed rather than a `query!` literal so the index-response filter is
    // the SAME expression the scan queries use -- see the module note above.
    let rows = sqlx::query_as::<_, ProxyCacheBrowseRow>(sqlx::AssertSqlSafe(&*format!(
        r#"
        SELECT path, size_bytes, checksum_sha256, content_type, cached_at
        FROM proxy_cache_artifacts
        WHERE repository_id = $1
          AND ($2::TEXT IS NULL OR path LIKE $2 ESCAPE '\')
          AND ($3::TEXT IS NULL OR path ILIKE $3 ESCAPE '\')
          AND ($4::TEXT IS NULL OR path > $4)
          AND {not_index}
          AND {not_placeholder}
        ORDER BY path
        LIMIT $5 OFFSET $6
        "#,
        not_index = not_cached_metadata_sql(format, "path"),
        not_placeholder = not_placeholder_sql!(),
    )))
    .bind(repository_id)
    .bind(prefix_like)
    .bind(q_like)
    .bind(after_path)
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(rows)
}

/// Exact match count for [`browse_page`]'s filters. The remote listing runs
/// it by default on `page=N` requests (#5255): with no `q` it is an
/// index-only scan of this repository's range of the `(repository_id,
/// path)` unique index, O(rows in the repository).
///
/// Excludes cached index responses and placeholders on the same terms as
/// [`browse_page`], so the count matches the rows the listing actually returns.
pub async fn browse_count(
    db: &PgPool,
    repository_id: Uuid,
    format: &RepositoryFormat,
    prefix_like: Option<&str>,
    q_like: Option<&str>,
) -> Result<i64> {
    let count = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*format!(
        r#"
        SELECT COUNT(*)::BIGINT
        FROM proxy_cache_artifacts
        WHERE repository_id = $1
          AND ($2::TEXT IS NULL OR path LIKE $2 ESCAPE '\')
          AND ($3::TEXT IS NULL OR path ILIKE $3 ESCAPE '\')
          AND {not_index}
          AND {not_placeholder}
        "#,
        not_index = not_cached_metadata_sql(format, "path"),
        not_placeholder = not_placeholder_sql!(),
    )))
    .bind(repository_id)
    .bind(prefix_like)
    .bind(q_like)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(count)
}

/// Every cached object path living under any of `path_prefixes`, ordered by
/// `path` and bounded by `limit` (#3270).
///
/// Mirrors the hosted-side `ArtifactService::list_by_path_prefixes` (same
/// `LIKE ANY` shape, same "caller supplies directory prefixes" contract) so
/// the remote Maven grouped listing can fill in each component's file list
/// from the proxy cache catalog the way the hosted one fills it from the
/// `artifacts` table. The caller passes O(page) prefixes and re-checks the
/// prefix in Rust, so an artifactId containing a `LIKE` wildcard (`_` is
/// legal in Maven coordinates) can only over-fetch, never mis-attribute; the
/// patterns are wrapped in [`crate::api::handlers::like_any_overmatch_accepted`]
/// to say so in code (#3557). Placeholders are skipped (#6580).
pub async fn paths_under_prefixes(
    db: &PgPool,
    repository_id: Uuid,
    path_prefixes: &[String],
    limit: i64,
) -> Result<Vec<String>> {
    Ok(
        files_under_prefixes(db, repository_id, path_prefixes, limit)
            .await?
            .into_iter()
            .map(|(path, _)| path)
            .collect(),
    )
}

/// [`paths_under_prefixes`] with each object's `size_bytes`, so the remote
/// Maven grouped listing can total a component from its files (artifact-keeper-web#1327).
pub async fn files_under_prefixes(
    db: &PgPool,
    repository_id: Uuid,
    path_prefixes: &[String],
    limit: i64,
) -> Result<Vec<(String, i64)>> {
    if path_prefixes.is_empty() || limit <= 0 {
        return Ok(Vec::new());
    }
    let patterns: Vec<String> = path_prefixes
        .iter()
        .map(|p| crate::api::handlers::like_any_overmatch_accepted(format!("{}%", p)))
        .collect();

    // Runtime-checked (not `query!`): keeps the offline `.sqlx` cache
    // untouched, matching `list_by_path_prefixes`'s untyped `LIKE ANY` query.
    let files: Vec<(String, i64)> = sqlx::query_as(concat!(
        "SELECT path, size_bytes FROM proxy_cache_artifacts \
         WHERE repository_id = $1 AND path LIKE ANY($2) AND ",
        not_placeholder_sql!(),
        " ORDER BY path LIMIT $3",
    ))
    .bind(repository_id)
    .bind(&patterns[..])
    .bind(limit)
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(files)
}

/// Keyset-paged catalog listing for one repository, ordered by `path`
/// (#2270 visibility / PF-002 seam). `after` is the last path from the previous
/// page (exclusive); pass `None` for the first page.
pub async fn list_paged(
    db: &PgPool,
    repository_id: Uuid,
    after: Option<&str>,
    limit: i64,
) -> Result<Vec<ProxyCacheEntry>> {
    let rows = sqlx::query!(
        r#"
        SELECT id, repository_id, path, storage_key, size_bytes,
               checksum_sha256, content_type
        FROM proxy_cache_artifacts
        WHERE repository_id = $1
          AND ($2::TEXT IS NULL OR path > $2)
        ORDER BY path
        LIMIT $3
        "#,
        repository_id,
        after,
        limit,
    )
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(|r| ProxyCacheEntry {
            id: r.id,
            repository_id: r.repository_id,
            path: r.path,
            storage_key: r.storage_key,
            size_bytes: r.size_bytes,
            checksum_sha256: r.checksum_sha256,
            content_type: r.content_type,
        })
        .collect())
}

/// One catalog row by `(repository_id, path)` -- the exact uniqueness key --
/// for the on-demand rescan path (#3396).
///
/// Scoped to `repository_id` and returning `None` for both "no such path" and
/// "that path is another repository's", so the caller's 404 is not a
/// cross-tenant existence oracle.
pub async fn find_cached_entry(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
) -> Result<Option<ProxyCacheEntry>> {
    let row = sqlx::query!(
        r#"
        SELECT id, repository_id, path, storage_key, size_bytes,
               checksum_sha256, content_type
        FROM proxy_cache_artifacts
        WHERE repository_id = $1 AND path = $2
        "#,
        repository_id,
        path,
    )
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(row.map(|r| ProxyCacheEntry {
        id: r.id,
        repository_id: r.repository_id,
        path: r.path,
        storage_key: r.storage_key,
        size_bytes: r.size_bytes,
        checksum_sha256: r.checksum_sha256,
        content_type: r.content_type,
    }))
}

/// Whether the repository has a cached object at any of `paths` (#7657). A
/// placeholder names no cached object and does not count. One probe of the
/// `(repository_id, path)` unique index per path.
pub async fn is_cached(db: &PgPool, repository_id: Uuid, paths: &[String]) -> Result<bool> {
    sqlx::query_scalar(concat!(
        "SELECT EXISTS (SELECT 1 FROM proxy_cache_artifacts \
         WHERE repository_id = $1 AND path = ANY($2) AND ",
        not_placeholder_sql!(),
        ")"
    ))
    .bind(repository_id)
    .bind(paths)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// Record one proxy-served download into the sibling `proxy_download_statistics`
/// table (#2270 / #2260), counted against the `proxy_cache_artifacts` catalog
/// row for `(repository_id, path)`.
///
/// On a cache MISS the authoritative catalog row is written asynchronously by
/// the streaming tee, and only once the client has fully consumed the body
/// (`CachePersister::tee_stream`'s commit arm). It therefore does not yet exist
/// when the serve is recorded, which previously made the FIRST download of each
/// freshly-cached object record +0 while every subsequent hit counted (#2537).
/// To make the first serve count, this ensures a catalog row for
/// `(repository_id, path)` exists — inserting a transient placeholder (`size 0`,
/// `checksum NULL`) the tee later refines IN PLACE with the true size/checksum
/// via its own `ON CONFLICT (repository_id, path) DO UPDATE` upsert — and
/// records the serve against that row's id, in one statement. `storage_key` /
/// `metadata_key` are the derived proxy-cache keys for the placeholder; both are
/// overwritten by the tee's authoritative upsert (and are only used when this
/// call actually inserts the row). A cache HIT (row already present) leaves the
/// authoritative body fields untouched and only bumps `last_accessed_at`, then
/// records — so exactly one `proxy_download_statistics` row is written per
/// serve, with no double count and the proxy sibling kept fully separate from
/// the hot `download_statistics` table.
///
/// The row also carries the serve's `(repository_id, path)` (#4539). That, not
/// `proxy_cache_id`, is the history key every reader joins on (#6648):
/// evicting or purging the catalog row leaves the download in place, a later
/// re-cache of the same path gets a new catalog id, and the placeholder of a
/// fill that never committed is removed. Hot-path cost: two more columns on
/// the one INSERT the serve already does.
///
/// The caller applies the HEAD guard, mirroring
/// `artifact_service::record_download`'s `is_head` short circuit so a metadata
/// probe never inflates the count. Best-effort: a failure is logged by the
/// caller, never surfaced to the client.
#[allow(clippy::too_many_arguments)]
pub async fn record_proxy_download(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
    storage_key: &str,
    metadata_key: &str,
    user_id: Option<Uuid>,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> Result<u64> {
    // #4542: the digest served is the catalog row's, read in the same
    // statement that links the serve to it. A cache hit records the digest of
    // the bytes it was served from; a fill's placeholder row has none yet, and
    // the fill attributes the serve when it commits
    // ([`attribute_fill_downloads`]). Runtime-checked so the offline `.sqlx`
    // cache carries no entry for it.
    let res = sqlx::query(
        r#"
        WITH ensured AS (
            INSERT INTO proxy_cache_artifacts
                (repository_id, path, storage_key, metadata_key, size_bytes,
                 cached_at, last_accessed_at)
            VALUES ($1, $2, $3, $4, 0, now(), now())
            ON CONFLICT (repository_id, path) DO UPDATE SET
                last_accessed_at = now()
            RETURNING id, checksum_sha256
        )
        INSERT INTO proxy_download_statistics
            (proxy_cache_id, repository_id, path, user_id, ip_address, user_agent,
             checksum_sha256)
        SELECT id, $1, $2, $5, $6, $7, checksum_sha256 FROM ensured
        "#,
    )
    .bind(repository_id)
    .bind(path)
    .bind(storage_key)
    .bind(metadata_key)
    .bind(user_id)
    .bind(ip_address)
    .bind(user_agent)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(res.rows_affected())
}

/// Attribute the serves a cache fill fed to the digest it committed (#4542).
///
/// A cold miss records its download against the catalog placeholder, which
/// has no digest until the fill's tee commits, and requests that joined the
/// fill in flight do the same. Once the fill knows the digest, every row
/// still without one that was served at the entry's `(repository_id, path)`
/// (#6648: the placeholder the serve linked to may have been removed and
/// re-inserted by now) and was recorded since
/// `since` (the fill's start, less a margin for clock skew between this
/// process and the database) received exactly these bytes. Older rows without
/// a digest are left alone: they predate this fill and may describe other
/// bytes at a mutable path.
pub async fn attribute_fill_downloads(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
    checksum_sha256: &str,
    since: chrono::DateTime<chrono::Utc>,
) -> Result<u64> {
    let res = sqlx::query(
        r#"
        UPDATE proxy_download_statistics d
           SET checksum_sha256 = $3
         WHERE d.repository_id = $1
           AND d.path = $2
           AND d.checksum_sha256 IS NULL
           AND d.downloaded_at >= $4
        "#,
    )
    .bind(repository_id)
    .bind(path)
    .bind(checksum_sha256)
    .bind(since)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(res.rows_affected())
}

/// The rows [`drop_unfilled_placeholder`] and [`sweep_unfilled_placeholders`]
/// remove (#6648): a placeholder ([`is_placeholder_catalog_row`]) with no
/// release stamped on it. A release made against an in-flight held fill
/// stands for the next fill of the path (#6043), so that row is kept.
macro_rules! unfilled_placeholder_sql {
    () => {
        "size_bytes = 0 AND checksum_sha256 IS NULL AND quarantine_released_at IS NULL"
    };
}

/// Remove the placeholder of a fill of `(repository_id, path)` that ended
/// at `ended` without committing (#6648): the streaming tee's writer calls it
/// on every exit that writes no catalog row (client gone, upstream error,
/// short body, over the object ceiling, digest mismatch, failed storage or
/// sidecar write). The download history keeps the serves, keyed on
/// `(repository_id, path)`. A row a fill has committed is never touched, and
/// neither is a placeholder a serve or a held fill touched after `ended`
/// (both bump `last_accessed_at`): another fill of the path is using it.
/// `ended` is this process's clock and `last_accessed_at` the database's, so
/// the comparison allows them 2 s of skew. Returns the rows removed (0 or 1).
pub async fn drop_unfilled_placeholder(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
    ended: chrono::DateTime<chrono::Utc>,
) -> Result<u64> {
    let res = sqlx::query(concat!(
        "DELETE FROM proxy_cache_artifacts WHERE repository_id = $1 AND path = $2 \
           AND COALESCE(last_accessed_at, cached_at) <= $3 + INTERVAL '2 seconds' AND ",
        unfilled_placeholder_sql!()
    ))
    .bind(repository_id)
    .bind(path)
    .bind(ended)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(res.rows_affected())
}

/// Rows [`sweep_unfilled_placeholders`] deletes per statement.
pub const PLACEHOLDER_SWEEP_BATCH_SIZE: i64 = 1000;

/// One batch of [`sweep_unfilled_placeholders`], oldest first, through the
/// partial index of migration 478. A placeholder reused by a later serve or
/// held fill keeps its `cached_at` but has its `last_accessed_at` bumped, so
/// both must be past the cutoff. The outer predicate is re-checked on each
/// row, so a fill that commits or reuses the row between the select and the
/// delete keeps it.
const SWEEP_PLACEHOLDERS_SQL: &str = concat!(
    "DELETE FROM proxy_cache_artifacts WHERE id = ANY (ARRAY( \
         SELECT id FROM proxy_cache_artifacts \
          WHERE size_bytes = 0 AND checksum_sha256 IS NULL \
            AND quarantine_released_at IS NULL \
            AND cached_at < NOW() - make_interval(secs => $1) \
            AND COALESCE(last_accessed_at, cached_at) < NOW() - make_interval(secs => $1) \
            AND ($3::uuid IS NULL OR repository_id = $3) \
          ORDER BY cached_at LIMIT $2)) \
       AND COALESCE(last_accessed_at, cached_at) < NOW() - make_interval(secs => $1) AND ",
    unfilled_placeholder_sql!()
);

/// Delete the placeholders created and last touched more than `older_than`
/// ago (#6648): what
/// [`drop_unfilled_placeholder`] cannot reach. A buffered fill records its
/// serve after its write failed, a deferred recorder can run after its fill
/// already ended, a pod can die mid-fill, and releases before this one never
/// removed any. `older_than` is the fill timeout, so a placeholder that old
/// belongs to no running fill except a streamed one still feeding a slow
/// client (streams have no deadline by default); removing that one is
/// harmless, its commit inserts the row again. Batches of `batch_size` until
/// none is left or `lost` is cancelled. Returns the rows deleted.
///
/// A placeholder a serve or a held fill reused within `older_than` is kept:
/// both writers bump its `last_accessed_at`, so a fill that picked up an old
/// leftover (and the release an admin makes against it, #5223) is not swept
/// from under it.
pub async fn sweep_unfilled_placeholders(
    db: &PgPool,
    older_than: std::time::Duration,
    batch_size: i64,
    lost: Option<&tokio_util::sync::CancellationToken>,
) -> Result<u64> {
    sweep_placeholders_in(db, older_than, batch_size, lost, None).await
}

/// [`sweep_unfilled_placeholders`] limited to one repository when `repository`
/// is set, so tests running in parallel never sweep each other's rows
async fn sweep_placeholders_in(
    db: &PgPool,
    older_than: std::time::Duration,
    batch_size: i64,
    lost: Option<&tokio_util::sync::CancellationToken>,
    repository: Option<Uuid>,
) -> Result<u64> {
    let mut deleted = 0;
    loop {
        if lost.is_some_and(|t| t.is_cancelled()) {
            return Ok(deleted);
        }
        let n = sqlx::query(SWEEP_PLACEHOLDERS_SQL)
            .bind(older_than.as_secs_f64())
            .bind(batch_size)
            .bind(repository)
            .execute(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .rows_affected();
        deleted += n;
        if n < batch_size as u64 {
            return Ok(deleted);
        }
    }
}

/// Record one proxy-served download of an object that was NOT written to the
/// proxy cache (#4551): one larger than the repository quota is streamed to
/// the client with no cache write, so no tee will ever refine a catalog
/// placeholder for it, and [`record_proxy_download`]'s placeholder would stay
/// behind as a cached 0-byte entry. The statistics row carries the history
/// key `(repository_id, path)` (#4539) and links to the catalog row only when
/// one already exists (whose `last_accessed_at` is bumped, as on a hit);
/// otherwise `proxy_cache_id` stays NULL. Runtime-checked so the offline
/// `.sqlx` cache is untouched.
pub async fn record_uncached_proxy_download(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
    user_id: Option<Uuid>,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> Result<u64> {
    let res = sqlx::query(
        r#"
        WITH touched AS (
            UPDATE proxy_cache_artifacts SET last_accessed_at = now()
             WHERE repository_id = $1 AND path = $2
            RETURNING id
        )
        INSERT INTO proxy_download_statistics
            (proxy_cache_id, repository_id, path, user_id, ip_address, user_agent)
        SELECT (SELECT id FROM touched), $1, $2, $3, $4, $5
        "#,
    )
    .bind(repository_id)
    .bind(path)
    .bind(user_id)
    .bind(ip_address)
    .bind(user_agent)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(res.rows_affected())
}

/// Recorded proxy-download counts for the given cached `paths`, keyed by path
/// (#3265). Paths with no recorded serve are absent from the map; the caller
/// substitutes zero. Keyed on `(repository_id, path)` (#4539), so the count
/// includes serves recorded before the entry was last evicted and re-cached.
///
/// Batched (`= ANY`) so a listing page costs one query rather than one per
/// row, mirroring `ArtifactService::get_download_stats_batch` on the hosted
/// side. Runtime-checked so the offline `.sqlx` cache is untouched.
pub async fn download_counts_by_paths(
    db: &PgPool,
    repository_id: Uuid,
    paths: &[String],
) -> Result<std::collections::HashMap<String, i64>> {
    if paths.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let rows: Vec<(String, i64)> = sqlx::query_as(
        r#"
        SELECT a.path, COUNT(d.id)::BIGINT
        FROM proxy_cache_artifacts a
        LEFT JOIN proxy_download_statistics d
               ON d.repository_id = a.repository_id AND d.path = a.path
        WHERE a.repository_id = $1
          AND a.path = ANY($2)
        GROUP BY a.path
        "#,
    )
    .bind(repository_id)
    .bind(paths)
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(rows.into_iter().collect())
}

/// Count of proxy downloads recorded for one repository, including serves of
/// objects since evicted from its cache (#4539).
/// Backs analytics that `UNION ALL` the hosted `download_statistics` count with
/// the proxy sibling; exposed here so the union math lives beside the table.
pub async fn download_count_by_repo(db: &PgPool, repository_id: Uuid) -> Result<i64> {
    let count = sqlx::query_scalar!(
        r#"
        SELECT COUNT(*)::BIGINT AS "count!"
        FROM proxy_download_statistics pds
        WHERE pds.repository_id = $1
        "#,
        repository_id
    )
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(count)
}

// ---------------------------------------------------------------------------
// Proxy-cache quarantine identity (#3912)
// ---------------------------------------------------------------------------

/// One catalog row's quarantine fields, read for the proxy-quarantine release
/// endpoint (#3912). `metadata_key` locates the cache sidecar whose
/// `quarantine_until` the release must also clear: the sidecar is the
/// read-path authority, this row the releasable identity.
#[derive(Debug, Clone)]
pub struct ProxyQuarantineRow {
    pub id: Uuid,
    pub metadata_key: String,
    pub quarantine_until: Option<chrono::DateTime<chrono::Utc>>,
    pub quarantine_released_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// One row's quarantine fields by `(repository_id, path)` — the exact
/// uniqueness key. Scoped to `repository_id` and returning `None` for both
/// "no such path" and "that path is another repository's", so the caller's
/// 404 is not a cross-tenant existence oracle. Runtime-checked so the
/// offline `.sqlx` cache is untouched.
pub async fn find_quarantine_row(
    db: &PgPool,
    repository_id: Uuid,
    path: &str,
) -> Result<Option<ProxyQuarantineRow>> {
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<chrono::DateTime<chrono::Utc>>,
        ),
    >(
        r#"
        SELECT id, metadata_key, quarantine_until, quarantine_released_at
        FROM proxy_cache_artifacts
        WHERE repository_id = $1 AND path = $2
        "#,
    )
    .bind(repository_id)
    .bind(path)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(row.map(
        |(id, metadata_key, quarantine_until, quarantine_released_at)| ProxyQuarantineRow {
            id,
            metadata_key,
            quarantine_until,
            quarantine_released_at,
        },
    ))
}

/// Record an admin's release of a held proxy-cache entry: the hold column is
/// cleared and the release stamped, atomically and exactly once.
///
/// The `WHERE` guard makes the release conditional on the row still being
/// under an unexpired, unreleased hold, so a double-release (or a release
/// racing a natural window elapse) affects zero rows and the caller answers
/// 409 — the same shape as the hosted `quarantine_service::transition`.
/// Returns the affected-row count.
pub async fn mark_quarantine_released(db: &PgPool, id: Uuid) -> Result<u64> {
    let res = sqlx::query(
        r#"
        UPDATE proxy_cache_artifacts
        SET quarantine_until = NULL, quarantine_released_at = now()
        WHERE id = $1
          AND quarantine_until IS NOT NULL
          AND quarantine_until > now()
          AND quarantine_released_at IS NULL
        "#,
    )
    .bind(id)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(res.rows_affected())
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use sqlx::PgPool;

    /// Insert a minimal remote `repositories` row so the catalog FK is
    /// satisfied, and return its id. Uses a unique key per call so the shared
    /// CI test database never collides across tests/reruns. Mirrors the
    /// minimal-insert pattern used elsewhere in the handler tests (only the
    /// NOT-NULL-without-default columns are supplied; a remote repo requires
    /// `upstream_url` per the `check_upstream_url` constraint).
    async fn insert_repo(pool: &PgPool) -> Uuid {
        let id = Uuid::new_v4();
        let key = format!("pcc-{}", id.simple());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, upstream_url) \
             VALUES ($1, $2, $2, $3, 'remote'::repository_type, 'pypi'::repository_format, \
                     'https://pypi.org/simple/')",
        )
        .bind(id)
        .bind(&key)
        .bind(format!("/tmp/{key}"))
        .execute(pool)
        .await
        .expect("insert repo");
        id
    }

    /// #5635: the default lives in one constant; explicit values win.
    #[test]
    fn catalog_sync_commit_parse_5635() {
        assert_eq!(parse_catalog_sync_commit(None), CATALOG_SYNC_COMMIT_DEFAULT);
        assert_eq!(
            parse_catalog_sync_commit(Some("bogus")),
            CATALOG_SYNC_COMMIT_DEFAULT
        );
        assert!(parse_catalog_sync_commit(Some(" TRUE ")));
        assert!(!parse_catalog_sync_commit(Some("off")));
    }

    /// #5635: `upsert_fill`'s asynchronous commit is a real commit: another
    /// connection sees the row and the ledger charge as soon as it returns,
    /// and the setting, local to the statement's own transaction, does not
    /// leak onto the pooled connection.
    #[tokio::test]
    async fn catalog_fill_async_commit_is_visible_and_scoped_5635() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let pool1 = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .expect("single-connection pool");
        let before: String = sqlx::query_scalar("SHOW synchronous_commit")
            .fetch_one(&pool1)
            .await
            .unwrap();
        // Inside the statement's transaction the setting really is off: run
        // the exact statement in an explicit transaction and read it back, so
        // a set_config that never ran (or a no-op) fails here.
        let mut tx = pool1.begin().await.unwrap();
        let _: bool = sqlx::query_scalar(UPSERT_FILL_SQL)
            .bind(repo)
            .bind("a/in-tx.whl")
            .bind("k")
            .bind("m")
            .bind(1i64)
            .bind(None::<&str>)
            .bind(None::<&str>)
            .bind(None::<&str>)
            .bind(None::<chrono::DateTime<chrono::Utc>>)
            .bind(false)
            .bind(true)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let inside: String = sqlx::query_scalar("SELECT current_setting('synchronous_commit')")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(inside, "off", "the upsert turns synchronous_commit off");
        tx.rollback().await.unwrap();
        let reset: String = sqlx::query_scalar("SELECT current_setting('synchronous_commit')")
            .fetch_one(&pool1)
            .await
            .unwrap();
        assert_eq!(reset, before, "and only for its own transaction");
        upsert_fill(
            &pool1, repo, "a/b.whl", "k", "m", 1234, None, None, None, None, false,
        )
        .await
        .expect("upsert_fill");
        let after: String = sqlx::query_scalar("SHOW synchronous_commit")
            .fetch_one(&pool1)
            .await
            .unwrap();
        assert_eq!(
            after, before,
            "the setting ends with the upsert's transaction"
        );
        let (rows, ledger): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM proxy_cache_artifacts WHERE repository_id = $1), \
                    COALESCE((SELECT proxy_bytes FROM repository_usage_ledger \
                              WHERE repository_id = $1), 0)::BIGINT",
        )
        .bind(repo)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((rows, ledger), (1, 1234));
        // The conflict arm takes the same path and charges only the delta.
        upsert_fill(
            &pool1, repo, "a/b.whl", "k", "m", 1000, None, None, None, None, false,
        )
        .await
        .expect("upsert_fill refresh");
        let ledger: i64 = sqlx::query_scalar(
            "SELECT proxy_bytes FROM repository_usage_ledger WHERE repository_id = $1",
        )
        .bind(repo)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(ledger, 1000);
        cleanup_repo(&pool, repo).await;
    }

    /// Remove the repo (and, via `ON DELETE CASCADE`, its catalog +
    /// proxy-download rows) so the shared test DB stays clean.
    /// #7443: the sweep drops negative-cache renewals whose window has passed
    /// and keeps the live ones.
    #[tokio::test]
    async fn sweep_drops_only_expired_negative_renewals_7443() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let now = chrono::Utc::now();
        let (expired, live) = (format!("neg-expired-{repo}"), format!("neg-live-{repo}"));
        record_negative_renewal(
            &pool,
            &expired,
            repo,
            now - chrono::Duration::seconds(90),
            now - chrono::Duration::seconds(45),
        )
        .await
        .expect("record the expired renewal");
        record_negative_renewal(&pool, &live, repo, now, now + chrono::Duration::seconds(45))
            .await
            .expect("record the live renewal");
        let swept = sweep_expired_negative_renewals(&pool, 1000).await;
        let expired_left = find_negative_renewal(&pool, &expired).await;
        let live_left = find_negative_renewal(&pool, &live).await;
        cleanup_repo(&pool, repo).await;

        assert!(swept.expect("sweep") >= 1);
        assert!(
            expired_left.expect("read").is_none(),
            "an expired renewal is swept"
        );
        assert!(live_left.expect("read").is_some(), "a live renewal is kept");
    }

    async fn cleanup_repo(pool: &PgPool, id: Uuid) {
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await;
    }

    /// Sample paths spanning both sides of the index/artifact boundary,
    /// including the near-misses that a substring match would wrongly catch.
    /// Shared by the Rust-side and SQL-side assertions so both are pinned to
    /// exactly the same expectations.
    const INDEX_PATH_SAMPLES: &[(&str, bool)] = &[
        // Cached upstream index responses.
        ("simple/idna/", true),
        ("simple/pyyaml/", true),
        ("simple/", true),
        ("simple/idna/index.v1+json", true),
        ("index.v1+json", true),
        // Real artifacts. None of these may ever be filtered out.
        ("simple/idna/idna-3.18-py3-none-any.whl", false),
        ("simple/pyyaml/PyYAML-5.3.1.tar.gz", false),
        // Near-misses: a package literally named `index`, and a file whose
        // name merely ENDS with the index basename. Substring matching would
        // silently hide both from the listing and from the scan counts.
        ("simple/index/index-1.0.tar.gz", false),
        ("simple/foo/my-index.v1+json", false),
        ("simple/foo/index.v1+json.asc", false),
        ("simple/foo/bar.whl", false),
    ];

    #[test]
    fn is_cached_index_path_matches_indexes_and_spares_artifacts() {
        for (path, expected) in INDEX_PATH_SAMPLES {
            assert_eq!(
                is_cached_index_path(path),
                *expected,
                "is_cached_index_path({:?}) should be {}",
                path,
                expected
            );
        }
    }

    /// [`cached_index_sql`] interpolates [`CACHED_INDEX_BASENAME`] into a SQL
    /// string literal and into `LIKE` patterns. Guard the two assumptions that
    /// makes: no quote (which would break out of the literal) and no `LIKE`
    /// metacharacter (which would silently widen the match).
    #[test]
    fn cached_index_basename_is_sql_safe() {
        for bad in ['\'', '%', '_', '\\'] {
            assert!(
                !CACHED_INDEX_BASENAME.contains(bad),
                "CACHED_INDEX_BASENAME must not contain {:?}; it is interpolated \
                 into a SQL literal and a LIKE pattern",
                bad
            );
        }
        let sql = cached_index_sql("pca.path");
        assert!(sql.contains("pca.path LIKE '%/'"));
        assert!(not_cached_index_sql("path").starts_with("NOT ("));
    }

    /// THE anti-drift test. [`is_cached_index_path`] and [`cached_index_sql`]
    /// are two encodings of one definition -- one used in Rust, one pushed into
    /// Postgres -- and the whole point of this predicate is that the artifact
    /// listing and the proxy-scan counts agree about what an artifact is.
    /// Evaluate the SQL form in the database over every sample and require it
    /// to return exactly what the Rust form returns.
    #[tokio::test]
    async fn cached_index_sql_and_rust_agree() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let paths: Vec<String> = INDEX_PATH_SAMPLES
            .iter()
            .map(|(p, _)| (*p).to_string())
            .collect();
        // Evaluate the predicate in Postgres against the samples as a values
        // list, so no catalog rows (and no repository fixture) are needed.
        let sql = format!(
            "SELECT s.path, {} AS is_index FROM UNNEST($1::TEXT[]) AS s(path) ORDER BY s.path",
            cached_index_sql("s.path")
        );
        let rows: Vec<(String, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
            .bind(&paths)
            .fetch_all(&pool)
            .await
            .expect("evaluate cached_index_sql in postgres");
        assert_eq!(rows.len(), INDEX_PATH_SAMPLES.len());
        for (path, sql_says) in rows {
            assert_eq!(
                sql_says,
                is_cached_index_path(&path),
                "SQL and Rust disagree about {:?}: SQL={}, Rust={}",
                path,
                sql_says,
                is_cached_index_path(&path)
            );
        }
    }

    /// #4305: for the npm family a cached path without a `/-/` segment is a
    /// packument, and the SQL form agrees with the Rust form on every sample,
    /// for an npm-family and a generic repository alike.
    #[tokio::test]
    async fn cached_metadata_sql_and_rust_agree_for_npm_packuments() {
        let samples = [
            ("@example-org/example-package", true),
            ("left-pad", true),
            ("-/v1/search", true),
            (
                "@example-org/example-package/-/example-package-1.0.0.tgz",
                false,
            ),
            ("left-pad/-/left-pad-1.3.0.tgz", false),
            ("simple/idna/", true),
        ];
        for format in [
            RepositoryFormat::Npm,
            RepositoryFormat::Yarn,
            RepositoryFormat::Pnpm,
        ] {
            for (path, metadata) in samples {
                assert_eq!(
                    is_cached_metadata_path(&format, path),
                    metadata,
                    "{format:?} {path}"
                );
            }
        }
        // Other formats keep the index-only rule.
        assert!(!is_cached_metadata_path(
            &RepositoryFormat::Generic,
            "left-pad"
        ));
        assert!(is_cached_metadata_path(
            &RepositoryFormat::Generic,
            "simple/idna/"
        ));

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let paths: Vec<String> = samples.iter().map(|(p, _)| (*p).to_string()).collect();
        for format in [RepositoryFormat::Npm, RepositoryFormat::Generic] {
            let sql = format!(
                "SELECT s.path, {} AS is_artifact FROM UNNEST($1::TEXT[]) AS s(path)",
                not_cached_metadata_sql(&format, "s.path")
            );
            let rows: Vec<(String, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(&paths)
                .fetch_all(&pool)
                .await
                .expect("evaluate not_cached_metadata_sql in postgres");
            assert_eq!(rows.len(), samples.len());
            for (path, is_artifact) in rows {
                assert_eq!(
                    is_artifact,
                    !is_cached_metadata_path(&format, &path),
                    "{format:?}: SQL and Rust disagree about {path:?}"
                );
            }
        }
    }

    /// The artifact listing must not surface cached index responses -- they
    /// rendered with an empty Name column -- while storage accounting must
    /// still count their bytes. Both halves in one test so a "fix" that simply
    /// stops caching or deletes the rows fails here.
    #[tokio::test]
    async fn browse_excludes_index_responses_but_storage_still_counts_them() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let seed = |path: &'static str, size: i64| {
            let pool = pool.clone();
            async move {
                upsert(
                    &pool,
                    repo,
                    path,
                    &format!("proxy-cache/idx/{path}/__content__"),
                    &format!("proxy-cache/idx/{path}/__cache_meta__.json"),
                    size,
                    Some("d"),
                    Some("text/html"),
                    None,
                    None,
                )
                .await
                .expect("seed");
            }
        };
        seed("simple/idna/", 26281).await;
        seed("simple/idna/index.v1+json", 1000).await;
        seed("simple/idna/idna-3.18-py3-none-any.whl", 65455).await;
        // Near-miss artifact: must survive the filter.
        seed("simple/index/index-1.0.tar.gz", 20).await;

        let rows = browse_page(
            &pool,
            repo,
            &RepositoryFormat::Generic,
            None,
            None,
            None,
            0,
            50,
        )
        .await
        .expect("browse");
        let listed: Vec<&str> = rows.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(
            listed,
            vec![
                "simple/idna/idna-3.18-py3-none-any.whl",
                "simple/index/index-1.0.tar.gz"
            ],
            "only real artifacts are listed"
        );
        assert!(
            rows.iter().all(|r| !r.path.ends_with('/')),
            "no empty-name rows"
        );
        assert_eq!(
            browse_count(&pool, repo, &RepositoryFormat::Generic, None, None)
                .await
                .expect("count"),
            2,
            "the exact count must match the rows the listing returns"
        );

        // Storage accounting is deliberately NOT filtered: the index responses
        // are real cached bytes on disk. This is why a repository's storage
        // total no longer reconciles with the sum of its listed artifacts.
        assert_eq!(
            sum_by_repo(&pool, repo).await.expect("sum"),
            26281 + 1000 + 65455 + 20,
            "storage accounting must still see cached index responses"
        );

        cleanup_repo(&pool, repo).await;
    }

    #[tokio::test]
    async fn test_upsert_is_idempotent_and_updates_in_place() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "simple/click/click-8.0.0-py3-none-any.whl";
        let key = format!("proxy-cache/upsert/{path}/__content__");
        let meta = format!("proxy-cache/upsert/{path}/__cache_meta__.json");

        upsert(
            &pool,
            repo,
            path,
            &key,
            &meta,
            100,
            Some("aaa"),
            Some("application/octet-stream"),
            None,
            None,
        )
        .await
        .expect("first upsert");
        // Re-cache the SAME logical object with a new size/checksum (mutable
        // overwrite): must UPDATE in place, not create a second row.
        upsert(
            &pool,
            repo,
            path,
            &key,
            &meta,
            250,
            Some("bbb"),
            Some("application/octet-stream"),
            None,
            None,
        )
        .await
        .expect("second upsert");

        let rows = list_paged(&pool, repo, None, 100).await.unwrap();
        assert_eq!(rows.len(), 1, "dedup on (repo, path): exactly one row");
        assert_eq!(rows[0].size_bytes, 250, "size updated to the latest write");
        assert_eq!(rows[0].checksum_sha256.as_deref(), Some("bbb"));
        assert_eq!(sum_by_repo(&pool, repo).await.unwrap(), 250);
        cleanup_repo(&pool, repo).await;
    }

    /// #4463: a fetch through a Remote whose URL embeds credentials records
    /// the upstream URL without them.
    #[tokio::test]
    async fn test_upsert_strips_upstream_userinfo_4463() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let fetched = format!("https://{}@up.example.test/base/p", "alice:s3cret");
        upsert(
            &pool,
            repo,
            "p",
            "k",
            "m",
            1,
            None,
            None,
            Some(&fetched),
            None,
        )
        .await
        .expect("upsert");
        let stored: Option<String> = sqlx::query_scalar(
            "SELECT upstream_url FROM proxy_cache_artifacts WHERE repository_id = $1",
        )
        .bind(repo)
        .fetch_one(&pool)
        .await
        .expect("read row");
        assert_eq!(stored.as_deref(), Some("https://up.example.test/base/p"));
        cleanup_repo(&pool, repo).await;
    }

    #[tokio::test]
    async fn test_delete_by_key_removes_row() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let key = format!("proxy-cache/{}/p/__content__", repo.simple());
        upsert(&pool, repo, "p", &key, "m", 42, Some("c"), None, None, None)
            .await
            .unwrap();
        assert_eq!(sum_by_repo(&pool, repo).await.unwrap(), 42);

        let deleted = delete_by_key(&pool, &key).await.unwrap();
        assert_eq!(deleted, 1, "one catalog row deleted on invalidate");
        assert_eq!(sum_by_repo(&pool, repo).await.unwrap(), 0);
        cleanup_repo(&pool, repo).await;
    }

    #[tokio::test]
    async fn test_backfill_inserts_then_does_not_clobber() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "simple/x/x-1.0.whl";
        let key = format!("proxy-cache/{}/k/__content__", repo.simple());

        // Absent -> backfill creates the row.
        backfill_from_sidecar(&pool, repo, path, &key, "m", 500, Some("sha"), None, None)
            .await
            .unwrap();
        let rows = list_paged(&pool, repo, None, 100).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].size_bytes, 500);

        // Present -> a second backfill must NOT clobber the authoritative body
        // (size and checksum are kept).
        backfill_from_sidecar(&pool, repo, path, &key, "m", 999, Some("other"), None, None)
            .await
            .unwrap();
        let rows = list_paged(&pool, repo, None, 100).await.unwrap();
        assert_eq!(rows.len(), 1, "still one row");
        assert_eq!(rows[0].size_bytes, 500, "backfill never overwrites size");
        assert_eq!(rows[0].checksum_sha256.as_deref(), Some("sha"));
        cleanup_repo(&pool, repo).await;
    }

    /// #7571: a cache hit's backfill writes nothing over a complete row
    /// accessed within the hour (`xmin` changes with every write or row
    /// version), and still bumps one last accessed before that, which is what
    /// keeps an entry that only gets HEAD hits from looking unused.
    #[tokio::test]
    async fn test_backfill_writes_a_complete_row_at_most_hourly_7571() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "simple/y/y-1.0.whl";
        let key = format!("proxy-cache/{}/y/__content__", repo.simple());
        upsert(
            &pool,
            repo,
            path,
            &key,
            "m",
            42,
            Some("c"),
            None,
            None,
            None,
        )
        .await
        .unwrap();

        for (age_minutes, writes) in [(30, false), (90, true)] {
            sqlx::query(
                "UPDATE proxy_cache_artifacts \
                 SET last_accessed_at = now() - make_interval(mins => $2) \
                 WHERE repository_id = $1",
            )
            .bind(repo)
            .bind(age_minutes)
            .execute(&pool)
            .await
            .unwrap();
            let row_state = || async {
                sqlx::query_as::<_, (String, bool)>(
                    "SELECT xmin::text, last_accessed_at > now() - INTERVAL '5 minutes' \
                     FROM proxy_cache_artifacts WHERE repository_id = $1",
                )
                .bind(repo)
                .fetch_one(&pool)
                .await
                .unwrap()
            };
            let (before, _) = row_state().await;
            backfill_from_sidecar(&pool, repo, path, &key, "m", 42, Some("c"), None, None)
                .await
                .unwrap();
            let (after, bumped) = row_state().await;
            assert_eq!(before != after, writes, "accessed {age_minutes} min ago");
            assert_eq!(bumped, writes, "accessed {age_minutes} min ago");
        }
        cleanup_repo(&pool, repo).await;
    }

    // --- #3305: the backfill must repair the placeholder row it races -------

    #[test]
    fn placeholder_predicate_needs_zero_size_and_null_checksum() {
        assert!(
            is_placeholder_catalog_row(0, None),
            "the row record_proxy_download inserts is the placeholder"
        );
        assert!(
            !is_placeholder_catalog_row(4096, None),
            "a sized row is authoritative even without a checksum"
        );
        assert!(
            !is_placeholder_catalog_row(0, Some("abc")),
            "a genuinely cached zero-byte object carries its checksum"
        );
        assert!(!is_placeholder_catalog_row(4096, Some("abc")));
    }

    /// #3305 regression test. `record_proxy_download` is awaited inline on the
    /// request and inserts a `size_bytes = 0` placeholder; the lazy backfill
    /// runs detached and normally loses that race. Before the fix its conflict
    /// arm only bumped `last_accessed_at`, so the placeholder was permanent and
    /// the #2218/#2270 self-healing was inert.
    ///
    /// The foreground insert is made to win DETERMINISTICALLY here (it is
    /// simply called first), and the assertions are on the REPAIRED VALUES —
    /// asserting a row merely exists, or that the backfill "ran", would pass
    /// with the bug in place.
    #[tokio::test]
    async fn test_backfill_repairs_the_placeholder_row_it_races() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "simple/racy/racy-2.0.whl";
        let key = format!("proxy-cache/{}/{path}/__content__", repo.simple());
        let meta = format!("proxy-cache/{}/{path}/__cache_meta__.json", repo.simple());

        // 1. The request path wins the race and leaves a placeholder.
        record_proxy_download(&pool, repo, path, &key, &meta, None, None, None)
            .await
            .expect("record serve");
        let rows = list_paged(&pool, repo, None, 100).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert!(
            is_placeholder_catalog_row(rows[0].size_bytes, rows[0].checksum_sha256.as_deref()),
            "precondition: the foreground insert left a placeholder"
        );

        // 2. The detached backfill arrives second and must REPAIR it.
        backfill_from_sidecar(
            &pool,
            repo,
            path,
            &key,
            &meta,
            8192,
            Some("realchecksum"),
            Some("application/octet-stream"),
            None,
        )
        .await
        .expect("backfill");

        let rows = list_paged(&pool, repo, None, 100).await.unwrap();
        assert_eq!(rows.len(), 1, "still exactly one row");
        assert_eq!(
            rows[0].size_bytes, 8192,
            "the placeholder's size must be repaired from the sidecar (#3305)"
        );
        assert_eq!(
            rows[0].checksum_sha256.as_deref(),
            Some("realchecksum"),
            "the placeholder's checksum must be repaired from the sidecar (#3305)"
        );
        assert_eq!(
            rows[0].content_type.as_deref(),
            Some("application/octet-stream"),
            "the placeholder's content type must be repaired from the sidecar (#3305)"
        );
        assert_eq!(
            sum_by_repo(&pool, repo).await.unwrap(),
            8192,
            "storage accounting must stop reading zeros for repaired entries"
        );
        cleanup_repo(&pool, repo).await;
    }

    /// The repair is scoped to placeholders: a genuinely cached zero-byte
    /// object (size 0 WITH a checksum) is authoritative and a later sidecar
    /// guess must not overwrite it.
    #[tokio::test]
    async fn test_backfill_does_not_repair_an_authoritative_zero_byte_row() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "simple/empty/empty-1.0.whl";
        let key = format!("proxy-cache/{}/{path}/__content__", repo.simple());

        upsert(
            &pool,
            repo,
            path,
            &key,
            "m",
            0,
            Some("e3b0c442"),
            None,
            None,
            None,
        )
        .await
        .expect("authoritative zero-byte upsert");

        backfill_from_sidecar(
            &pool,
            repo,
            path,
            "other-key",
            "m2",
            77,
            Some("wrong"),
            None,
            None,
        )
        .await
        .expect("backfill");

        let rows = list_paged(&pool, repo, None, 100).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].size_bytes, 0, "authoritative size preserved");
        assert_eq!(rows[0].checksum_sha256.as_deref(), Some("e3b0c442"));
        assert_eq!(
            rows[0].storage_key, key,
            "authoritative storage key preserved"
        );
        cleanup_repo(&pool, repo).await;
    }

    /// #2537: the FIRST serve of a freshly-cached object must count even though
    /// its authoritative catalog row is written asynchronously by the streaming
    /// tee only after the client drains the body. The recorder ensures the row
    /// (transient placeholder) so the first serve records +1, the tee later
    /// refines that same row in place, and subsequent hits keep counting — with
    /// exactly one `proxy_download_statistics` row per serve.
    #[tokio::test]
    async fn test_record_proxy_download_counts_first_serve_before_tee_commit() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "simple/pkg/pkg-1.0.whl";
        let key = format!("proxy-cache/{}/{path}/__content__", repo.simple());
        let meta = format!("proxy-cache/{}/{path}/__cache_meta__.json", repo.simple());

        // FIRST serve on a cache miss: no authoritative catalog row exists yet
        // (the tee has not committed), but the serve must still count.
        let n = record_proxy_download(
            &pool,
            repo,
            path,
            &key,
            &meta,
            None,
            Some("1.2.3.4"),
            Some("pip/24"),
        )
        .await
        .unwrap();
        assert_eq!(
            n, 1,
            "first serve counts even before the tee commits the row"
        );
        assert_eq!(download_count_by_repo(&pool, repo).await.unwrap(), 1);

        // A transient placeholder row now exists (size 0, awaiting refresh).
        let rows = list_paged(&pool, repo, None, 100).await.unwrap();
        assert_eq!(rows.len(), 1, "one catalog row ensured by the first serve");
        assert_eq!(rows[0].size_bytes, 0, "placeholder awaits the tee refresh");

        // The tee commit refines the SAME row in place with the true size /
        // checksum (no duplicate row).
        upsert(
            &pool,
            repo,
            path,
            &key,
            &meta,
            4096,
            Some("c"),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let rows = list_paged(&pool, repo, None, 100).await.unwrap();
        assert_eq!(
            rows.len(),
            1,
            "tee upsert refines in place, no duplicate row"
        );
        assert_eq!(rows[0].size_bytes, 4096, "tee filled the true size");

        // SECOND serve (a warm cache hit) counts too: exactly one more row.
        let n = record_proxy_download(&pool, repo, path, &key, &meta, None, None, None)
            .await
            .unwrap();
        assert_eq!(n, 1, "warm hit records one more download");
        assert_eq!(download_count_by_repo(&pool, repo).await.unwrap(), 2);
        cleanup_repo(&pool, repo).await;
    }

    #[tokio::test]
    async fn test_list_paged_is_keyset_ordered() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        for p in ["a/1", "b/2", "c/3"] {
            upsert(
                &pool,
                repo,
                p,
                &format!("proxy-cache/{}/{p}/__content__", repo.simple()),
                "m",
                1,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        }
        let first = list_paged(&pool, repo, None, 2).await.unwrap();
        assert_eq!(
            first.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(),
            ["a/1", "b/2"]
        );
        let next = list_paged(&pool, repo, Some("b/2"), 2).await.unwrap();
        assert_eq!(
            next.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(),
            ["c/3"]
        );
        cleanup_repo(&pool, repo).await;
    }

    /// PF-002 (#2519): the browse page must return exact contents across a
    /// full keyset walk, with each call bounded by `limit` — it must never
    /// hand the caller the whole cached set at once.
    #[tokio::test]
    async fn test_browse_page_keyset_walk_is_bounded_and_exact() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let total = 25usize;
        let per_page = 10usize;
        for i in 0..total {
            let p = format!("pkg/obj-{i:03}.bin");
            upsert(
                &pool,
                repo,
                &p,
                &format!("proxy-cache/{}/{p}/__content__", repo.simple()),
                "m",
                i as i64,
                Some("c"),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        }

        let mut walked: Vec<String> = Vec::new();
        let mut after: Option<String> = None;
        let mut pages = 0;
        loop {
            let rows = browse_page(
                &pool,
                repo,
                &RepositoryFormat::Generic,
                None,
                None,
                after.as_deref(),
                0,
                (per_page + 1) as i64,
            )
            .await
            .unwrap();
            // Bounded: never more than per_page + 1 rows per call, even
            // though 25 rows exist.
            assert!(rows.len() <= per_page + 1, "page is bounded by limit");
            let has_more = rows.len() > per_page;
            let page_rows = &rows[..rows.len().min(per_page)];
            walked.extend(page_rows.iter().map(|r| r.path.clone()));
            pages += 1;
            match (has_more, pages) {
                (true, 1 | 2) => {} // first two pages are full with more behind
                (false, 3) => break,
                (hm, n) => panic!("unexpected has_more={hm} on page {n}"),
            }
            after = page_rows.last().map(|r| r.path.clone());
        }

        let expected: Vec<String> = (0..total).map(|i| format!("pkg/obj-{i:03}.bin")).collect();
        assert_eq!(walked, expected, "full walk yields every row exactly once");
        assert_eq!(
            browse_count(&pool, repo, &RepositoryFormat::Generic, None, None)
                .await
                .unwrap(),
            25
        );
        cleanup_repo(&pool, repo).await;
    }

    /// PF-002 (#2519): prefix + substring filters match the legacy in-memory
    /// semantics (prefix = starts_with, `q` = case-insensitive substring) and
    /// LIKE metacharacters in user input match literally.
    #[tokio::test]
    async fn test_browse_page_filters_and_like_escaping() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        // Paths are all-lowercase and same-case so the asserted relative
        // order is identical under any database collation (C vs linguistic);
        // case-insensitivity is exercised through the QUERY side below.
        for p in ["a/one.whl", "a/two.whl", "b/100%_done.whl", "b/100xy.whl"] {
            upsert(
                &pool,
                repo,
                p,
                &format!("proxy-cache/{}/{p}/__content__", repo.simple()),
                "m",
                1,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        }
        let escape = |s: &str| {
            let mut out = String::new();
            for ch in s.chars() {
                if matches!(ch, '\\' | '%' | '_') {
                    out.push('\\');
                }
                out.push(ch);
            }
            out
        };

        // Prefix filter: starts_with semantics.
        let rows = browse_page(
            &pool,
            repo,
            &RepositoryFormat::Generic,
            Some("a/%"),
            None,
            None,
            0,
            10,
        )
        .await
        .unwrap();
        assert_eq!(
            rows.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
            ["a/one.whl", "a/two.whl"]
        );

        // Substring filter is case-insensitive, like the legacy
        // `to_lowercase().contains()` filter: an upper-cased needle still
        // matches the lower-cased stored path.
        let rows = browse_page(
            &pool,
            repo,
            &RepositoryFormat::Generic,
            None,
            Some("%TWO%"),
            None,
            0,
            10,
        )
        .await
        .unwrap();
        assert_eq!(
            rows.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
            ["a/two.whl"]
        );

        // `%` / `_` in user input match literally once escaped: `100%_`
        // must match only the literal path, not wildcard onto `100xy`.
        let q = format!("%{}%", escape("100%_"));
        let rows = browse_page(
            &pool,
            repo,
            &RepositoryFormat::Generic,
            None,
            Some(&q),
            None,
            0,
            10,
        )
        .await
        .unwrap();
        assert_eq!(
            rows.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
            ["b/100%_done.whl"]
        );
        assert_eq!(
            browse_count(&pool, repo, &RepositoryFormat::Generic, None, Some(&q))
                .await
                .unwrap(),
            1,
            "count applies the same escaped filters as the page"
        );
        cleanup_repo(&pool, repo).await;
    }

    /// `has_rows` distinguishes a cataloged repo from a pre-catalog (or empty)
    /// one, which is what gates the legacy storage-listing fallback.
    #[tokio::test]
    async fn test_has_rows_gates_catalog_vs_fallback() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        assert!(!has_rows(&pool, repo).await.unwrap(), "empty catalog");
        upsert(&pool, repo, "p", "proxy-k", "m", 1, None, None, None, None)
            .await
            .unwrap();
        assert!(has_rows(&pool, repo).await.unwrap(), "cataloged repo");
        cleanup_repo(&pool, repo).await;
    }

    /// Accounting UNION (#2218): a remote repo's `storage_used_bytes` sums the
    /// proxy-cache catalog, excludes legacy `proxy-cache/%` rows still in
    /// `artifacts` (dedup-safe), and includes hosted (non-proxy) artifact rows.
    #[tokio::test]
    async fn test_storage_usage_unions_catalog_and_excludes_legacy_proxy_rows() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;

        // Hosted (non-proxy) artifact row: counted.
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key) VALUES ($1, 'a/hosted.whl', 'hosted.whl', 100, 'h', \
             'application/octet-stream', $2)",
        )
        .bind(repo)
        .bind(format!("{}/hosted.whl", repo.simple()))
        .execute(&pool)
        .await
        .expect("insert hosted artifact");

        // Legacy pre-#1280 proxy leftover row in `artifacts`: EXCLUDED so it is
        // not double counted against the catalog.
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key) VALUES ($1, 'legacy', 'legacy', 500, 'l', \
             'application/octet-stream', $2)",
        )
        .bind(repo)
        .bind(format!("proxy-cache/{}/legacy/__content__", repo.simple()))
        .execute(&pool)
        .await
        .expect("insert legacy proxy artifact");

        // Catalog row: counted.
        upsert(
            &pool,
            repo,
            "simple/pkg/pkg.whl",
            &format!("proxy-cache/{}/k/__content__", repo.simple()),
            "m",
            250,
            Some("c"),
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let usage = crate::services::repository_service::RepositoryService::new(pool.clone())
            .get_storage_usage(repo)
            .await
            .expect("storage usage");
        assert_eq!(
            usage, 350,
            "hosted(100) + catalog(250); legacy proxy-cache/% artifact(500) excluded"
        );
        cleanup_repo(&pool, repo).await;
    }

    /// Catalog a set of cached object paths for one repository, deriving a
    /// plausible content storage key for each. Shared by the #3270 / #3265
    /// tests below so the fixture setup is written once.
    async fn cache_paths(pool: &PgPool, repo: Uuid, paths: &[&str]) {
        for path in paths {
            upsert(
                pool,
                repo,
                path,
                &format!("proxy-cache/{}/{path}/__content__", repo.simple()),
                "m",
                10,
                Some("c"),
                None,
                None,
                None,
            )
            .await
            .expect("catalog cached path");
        }
    }

    /// #3270: the remote Maven grouped listing fills each component's file
    /// list from this query, so it must return every object under the GAV
    /// directory and nothing from a sibling GAV.
    #[tokio::test]
    async fn test_paths_under_prefixes_scopes_to_the_given_directories() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        cache_paths(
            &pool,
            repo,
            &[
                "com/google/guava/guava/33.6.0-jre/guava-33.6.0-jre.jar",
                "com/google/guava/guava/33.6.0-jre/guava-33.6.0-jre.pom",
                "com/google/guava/guava/32.0.0-jre/guava-32.0.0-jre.jar",
                "org/other/thing/1.0/thing-1.0.jar",
            ],
        )
        .await;

        let found = paths_under_prefixes(
            &pool,
            repo,
            &["com/google/guava/guava/33.6.0-jre/".to_string()],
            100,
        )
        .await
        .expect("prefix query");
        assert_eq!(
            found,
            vec![
                "com/google/guava/guava/33.6.0-jre/guava-33.6.0-jre.jar".to_string(),
                "com/google/guava/guava/33.6.0-jre/guava-33.6.0-jre.pom".to_string(),
            ],
            "only the requested GAV directory, ordered by path"
        );

        // No prefixes / a non-positive limit short-circuit without a query.
        assert!(paths_under_prefixes(&pool, repo, &[], 100)
            .await
            .unwrap()
            .is_empty());
        assert!(paths_under_prefixes(
            &pool,
            repo,
            &["com/google/guava/guava/33.6.0-jre/".to_string()],
            0
        )
        .await
        .unwrap()
        .is_empty());
        cleanup_repo(&pool, repo).await;
    }

    /// #3265: proxy serves were recorded but never surfaced, so every cached
    /// row in the remote listing reported `download_count: 0`.
    #[tokio::test]
    async fn test_download_counts_by_paths_reports_recorded_serves() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let served = "com/google/guava/guava/33.6.0-jre/guava-33.6.0-jre.jar";
        let untouched = "com/google/guava/guava/33.6.0-jre/guava-33.6.0-jre.pom";
        cache_paths(&pool, repo, &[served, untouched]).await;
        for _ in 0..3 {
            record_proxy_download(&pool, repo, served, "k", "m", None, None, None)
                .await
                .unwrap();
        }

        let counts =
            download_counts_by_paths(&pool, repo, &[served.to_string(), untouched.to_string()])
                .await
                .expect("count query");
        assert_eq!(counts.get(served).copied(), Some(3));
        assert_eq!(
            counts.get(untouched).copied(),
            Some(0),
            "a cached-but-never-served object reports zero, not absent"
        );
        assert!(download_counts_by_paths(&pool, repo, &[])
            .await
            .unwrap()
            .is_empty());
        cleanup_repo(&pool, repo).await;
    }

    /// `(proxy_cache_id IS NULL, repository_id, path)` of every proxy
    /// download row recorded for `repo`.
    async fn history_rows(pool: &PgPool, repo: Uuid) -> Vec<(bool, Uuid, String)> {
        sqlx::query_as(
            "SELECT proxy_cache_id IS NULL, repository_id, path \
             FROM proxy_download_statistics WHERE repository_id = $1 ORDER BY downloaded_at",
        )
        .bind(repo)
        .fetch_all(pool)
        .await
        .expect("read history rows")
    }

    /// #4539: evicting a cache entry (the lifecycle sweep deletes the catalog
    /// row) keeps its download history, keyed on `(repository_id, path)`; a
    /// re-cache of the same path continues the same count; deleting the
    /// repository still removes the history.
    #[tokio::test]
    async fn test_download_history_survives_eviction_and_recache_4539() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "simple/pkg/pkg-2.0.whl";
        for _ in 0..2 {
            record_proxy_download(&pool, repo, path, "k", "m", None, None, None)
                .await
                .unwrap();
        }
        assert_eq!(
            history_rows(&pool, repo).await,
            vec![(false, repo, path.to_string()); 2],
            "each serve is keyed on the coordinate it was served from"
        );

        // Lifecycle eviction / cache purge deletes the catalog row.
        sqlx::query("DELETE FROM proxy_cache_artifacts WHERE repository_id = $1")
            .bind(repo)
            .execute(&pool)
            .await
            .expect("evict");
        assert_eq!(
            history_rows(&pool, repo).await,
            vec![(false, repo, path.to_string()); 2],
            "eviction leaves the history rows as they were and never deletes them (#6504)"
        );
        assert_eq!(download_count_by_repo(&pool, repo).await.unwrap(), 2);

        // Re-cached and served again: a new catalog row, one continuous count.
        record_proxy_download(&pool, repo, path, "k", "m", None, None, None)
            .await
            .unwrap();
        let counts = download_counts_by_paths(&pool, repo, &[path.to_string()])
            .await
            .unwrap();
        assert_eq!(counts.get(path).copied(), Some(3));
        assert_eq!(download_count_by_repo(&pool, repo).await.unwrap(), 3);

        cleanup_repo(&pool, repo).await;
        assert!(
            history_rows(&pool, repo).await.is_empty(),
            "deleting the repository still deletes its proxy download history"
        );
    }

    /// #4539 rolling deploy: a pod still on the previous release inserts
    /// `proxy_cache_id` only; migration 277's trigger keys the row from the
    /// catalog so it is not left unkeyed once eviction stops deleting it.
    #[tokio::test]
    async fn test_legacy_insert_is_keyed_by_trigger_4539() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "simple/legacy/legacy-1.0.whl";
        upsert(&pool, repo, path, "k", "m", 7, None, None, None, None)
            .await
            .expect("cache row");
        sqlx::query(
            "INSERT INTO proxy_download_statistics (proxy_cache_id) \
             SELECT id FROM proxy_cache_artifacts WHERE repository_id = $1",
        )
        .bind(repo)
        .execute(&pool)
        .await
        .expect("legacy insert");
        assert_eq!(
            history_rows(&pool, repo).await,
            vec![(false, repo, path.to_string())]
        );
        cleanup_repo(&pool, repo).await;
    }

    /// #4539: migration 278's batched backfill keys a row that predates the
    /// key columns, and is safe to run again (it is `-- no-transaction` and
    /// re-runs in full after an interruption).
    #[tokio::test]
    async fn test_history_backfill_migration_keys_old_rows_4539() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "simple/old/old-1.0.whl";
        record_proxy_download(&pool, repo, path, "k", "m", None, None, None)
            .await
            .unwrap();
        // Shape of a row written before migration 277.
        sqlx::query(
            "UPDATE proxy_download_statistics SET repository_id = NULL, path = NULL \
             WHERE proxy_cache_id IN (SELECT id FROM proxy_cache_artifacts WHERE repository_id = $1)",
        )
        .bind(repo)
        .execute(&pool)
        .await
        .expect("strip key");
        assert!(history_rows(&pool, repo).await.is_empty());

        let backfill =
            include_str!("../../migrations/278_proxy_download_statistics_history_backfill.sql");
        for _ in 0..2 {
            sqlx::raw_sql(backfill)
                .execute(&pool)
                .await
                .expect("run backfill");
        }
        assert_eq!(
            history_rows(&pool, repo).await,
            vec![(false, repo, path.to_string())]
        );
        cleanup_repo(&pool, repo).await;
    }

    /// #4542: a cold-miss serve is recorded against the placeholder (no
    /// digest yet); the fill's commit attributes it. A row recorded before the
    /// fill started is left alone, and a hit after the commit carries the
    /// digest from the catalog row.
    #[tokio::test]
    async fn test_fill_attributes_the_serves_it_fed_4542() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let (repo, _key, _dir) =
            crate::api::handlers::test_db_helpers::create_repo(&pool, "remote", "pypi").await;
        let path = format!("simple/fill/{}.whl", Uuid::new_v4());
        let storage_key = format!("proxy-cache/{repo}/{path}/__content__");
        let metadata_key = format!("proxy-cache/{repo}/{path}/__cache_meta__.json");
        let digest = format!("{:0>64}", Uuid::new_v4().simple());
        let record = || {
            record_proxy_download(
                &pool,
                repo,
                &path,
                &storage_key,
                &metadata_key,
                None,
                None,
                None,
            )
        };

        record().await.unwrap();
        // An older digest-less row (a previous fill, or a 1.11 pod) predates
        // this fill.
        sqlx::query(
            "UPDATE proxy_download_statistics SET downloaded_at = NOW() - INTERVAL '1 day' \
             WHERE repository_id = $1",
        )
        .bind(repo)
        .execute(&pool)
        .await
        .unwrap();
        let fill_started = chrono::Utc::now() - chrono::Duration::seconds(60);
        record().await.unwrap();
        upsert(
            &pool,
            repo,
            &path,
            &storage_key,
            &metadata_key,
            16,
            Some(&digest),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let attributed = attribute_fill_downloads(&pool, repo, &path, &digest, fill_started)
            .await
            .unwrap();
        record().await.unwrap();

        let rows: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT checksum_sha256 FROM proxy_download_statistics \
             WHERE repository_id = $1 ORDER BY downloaded_at",
        )
        .bind(repo)
        .fetch_all(&pool)
        .await
        .unwrap();
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(&pool)
            .await;

        assert_eq!(attributed, 1);
        assert_eq!(rows, vec![None, Some(digest.clone()), Some(digest)]);
    }

    /// The quarantine columns of one row, for the #5223 tests.
    async fn hold_cols(
        pool: &PgPool,
        repo: Uuid,
        path: &str,
    ) -> (
        Option<chrono::DateTime<chrono::Utc>>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) {
        let row = find_quarantine_row(pool, repo, path)
            .await
            .unwrap()
            .expect("catalog row");
        (row.quarantine_until, row.quarantine_released_at)
    }

    /// #5223: a held fill's row exists before its 409, a release lands on it
    /// mid-fetch, and the commit keeps the release instead of resetting it.
    /// A second fill of the same path that starts after the release (its
    /// marker finds the in-flight placeholder) does not undo it either: the
    /// "possibly related" re-imposed hold.
    #[tokio::test]
    async fn test_release_during_held_fill_survives_commit_5223() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "pkg/held-5223.whl";
        let until = chrono::Utc::now() + chrono::Duration::hours(1);

        mark_hold_fetching(&pool, repo, path, "k", "m", until)
            .await
            .unwrap();
        let row = find_quarantine_row(&pool, repo, path)
            .await
            .unwrap()
            .expect("the held fill is recorded before its 409");
        assert_eq!(mark_quarantine_released(&pool, row.id).await.unwrap(), 1);

        // A concurrent fill of the same path records its own hold, and is
        // told the path is already released (#6043).
        assert!(mark_hold_fetching(&pool, repo, path, "k", "m", until)
            .await
            .unwrap());
        let (held, released) = hold_cols(&pool, repo, path).await;
        assert!(
            held.is_none() && released.is_some(),
            "{held:?} {released:?}"
        );

        // Both fills commit with the hold they computed.
        for _ in 0..2 {
            let stands = upsert_fill(
                &pool,
                repo,
                path,
                "k",
                "m",
                9,
                Some("c"),
                None,
                None,
                Some(until),
                true,
            )
            .await
            .unwrap();
            assert!(stands, "the release made during the fill stands");
        }
        let (held, released) = hold_cols(&pool, repo, path).await;
        cleanup_repo(&pool, repo).await;
        assert!(held.is_none(), "{held:?}");
        assert!(released.is_some());
    }

    /// #5223: outside a fill the existing contract is unchanged. A new fetch
    /// of an authoritative, released row is a new upstream evaluation: its
    /// marker re-imposes the hold, and a plain [`upsert`] resets the release.
    #[tokio::test]
    async fn test_new_fill_of_released_entry_is_held_again_5223() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let until = chrono::Utc::now() + chrono::Duration::hours(1);

        for (i, refill_marks) in [true, false].into_iter().enumerate() {
            let path = format!("pkg/refetch-{i}.whl");
            upsert(
                &pool,
                repo,
                &path,
                "k",
                "m",
                9,
                Some("c"),
                None,
                None,
                Some(until),
            )
            .await
            .unwrap();
            let row = find_quarantine_row(&pool, repo, &path)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(mark_quarantine_released(&pool, row.id).await.unwrap(), 1);

            let stands = if refill_marks {
                mark_hold_fetching(&pool, repo, &path, "k", "m", until)
                    .await
                    .unwrap();
                let (held, released) = hold_cols(&pool, repo, &path).await;
                assert!(held.is_some() && released.is_none(), "marker re-holds");
                upsert_fill(
                    &pool,
                    repo,
                    &path,
                    "k",
                    "m",
                    9,
                    Some("c"),
                    None,
                    None,
                    Some(until),
                    true,
                )
                .await
                .unwrap()
            } else {
                upsert_fill(
                    &pool,
                    repo,
                    &path,
                    "k",
                    "m",
                    9,
                    Some("c"),
                    None,
                    None,
                    Some(until),
                    false,
                )
                .await
                .unwrap()
            };
            let (held, released) = hold_cols(&pool, repo, &path).await;
            assert!(!stands);
            assert!(
                held.is_some() && released.is_none(),
                "{held:?} {released:?}"
            );
        }
        cleanup_repo(&pool, repo).await;
    }

    // --- #6580: placeholders are no cached object ---------------------------

    /// The SQL predicate and [`is_placeholder_catalog_row`] agree on every
    /// combination, so the walkers and the Rust helper cannot drift apart.
    #[tokio::test]
    async fn not_placeholder_sql_mirrors_the_rust_predicate_6580() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        for (size, checksum) in [
            (0i64, None),
            (4096, None),
            (0, Some("abc")),
            (4096, Some("abc")),
        ] {
            let real: bool = sqlx::query_scalar(concat!(
                "SELECT ",
                not_placeholder_sql!("t."),
                " FROM (SELECT $1::BIGINT AS size_bytes, $2::TEXT AS checksum_sha256) t"
            ))
            .bind(size)
            .bind(checksum)
            .fetch_one(&pool)
            .await
            .expect("evaluate predicate");
            assert_eq!(
                real,
                !is_placeholder_catalog_row(size, checksum),
                "size {size}, checksum {checksum:?}"
            );
        }
    }

    /// A fill that never committed leaves the serve's placeholder behind
    /// (#6580). The catalog walkers must not list it as a cached object, while
    /// the row itself stays for the download history linked to it.
    #[tokio::test]
    async fn catalog_walkers_skip_an_unfilled_placeholder_6580() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let cached = "pkg/a/a-1.0.tar.gz";
        let unfilled = "pkg/a/a-2.0.tar.gz";
        upsert(
            &pool,
            repo,
            cached,
            "k1",
            "m1",
            10,
            Some("c1"),
            None,
            None,
            None,
        )
        .await
        .expect("authoritative row");
        record_proxy_download(&pool, repo, unfilled, "k2", "m2", None, None, None)
            .await
            .expect("serve records its placeholder");

        let listed: Vec<String> = browse_page(
            &pool,
            repo,
            &RepositoryFormat::Generic,
            None,
            None,
            None,
            0,
            50,
        )
        .await
        .expect("browse")
        .into_iter()
        .map(|r| r.path)
        .collect();
        assert_eq!(listed, vec![cached.to_string()]);
        assert_eq!(
            browse_count(&pool, repo, &RepositoryFormat::Generic, None, None)
                .await
                .expect("count"),
            1
        );
        assert_eq!(
            paths_under_prefixes(&pool, repo, &["pkg/a/".to_string()], 50)
                .await
                .expect("prefix walk"),
            vec![cached.to_string()]
        );
        assert_eq!(
            download_count_by_repo(&pool, repo).await.expect("history"),
            1,
            "the placeholder's serve keeps counting"
        );
        cleanup_repo(&pool, repo).await;
    }

    /// Paths of `repo`'s catalog rows.
    async fn catalog_paths(pool: &PgPool, repo: Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT path FROM proxy_cache_artifacts WHERE repository_id = $1 ORDER BY path",
        )
        .bind(repo)
        .fetch_all(pool)
        .await
        .expect("catalog paths")
    }

    /// #6648: a fill that ended without committing removes the placeholder
    /// its serve recorded. A committed row and a placeholder carrying a
    /// release are kept, and the download history stays.
    #[tokio::test]
    async fn drop_unfilled_placeholder_removes_only_the_placeholder_6648() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let (unfilled, committed, released) = ("p/a-1.whl", "p/b-1.whl", "p/c-1.whl");
        for path in [unfilled, committed, released] {
            record_proxy_download(&pool, repo, path, "k", "m", None, None, None)
                .await
                .expect("serve records its placeholder");
        }
        upsert(
            &pool,
            repo,
            committed,
            "k",
            "m",
            0,
            Some("e3b0"),
            None,
            None,
            None,
        )
        .await
        .expect("an empty object commits with its checksum");
        sqlx::query(
            "UPDATE proxy_cache_artifacts SET quarantine_until = NOW() + INTERVAL '1 day', \
             quarantine_released_at = NOW() WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo)
        .bind(released)
        .execute(&pool)
        .await
        .expect("release the held placeholder");

        let mut removed = 0;
        for path in [unfilled, committed, released] {
            removed += drop_unfilled_placeholder(&pool, repo, path, chrono::Utc::now())
                .await
                .expect("drop");
        }

        assert_eq!(removed, 1);
        assert_eq!(
            catalog_paths(&pool, repo).await,
            vec![committed.to_string(), released.to_string()]
        );
        assert_eq!(download_count_by_repo(&pool, repo).await.unwrap(), 3);
        assert_eq!(
            download_counts_by_paths(&pool, repo, &[committed.to_string()])
                .await
                .unwrap()
                .get(committed)
                .copied(),
            Some(1)
        );
        cleanup_repo(&pool, repo).await;
    }

    /// #6648: the sweep removes the placeholders older than the fill timeout
    /// and nothing else: not a younger one (its fill may still run), not a
    /// committed row of the same age, not a released placeholder. The serves
    /// recorded against the removed rows still count.
    #[tokio::test]
    async fn sweep_removes_only_placeholders_older_than_the_fill_timeout_6648() {
        let _serial = tdh::placeholder_sweep_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let (old, young, committed, released) = (
            "s/old-1.whl",
            "s/young-1.whl",
            "s/committed-1.whl",
            "s/released-1.whl",
        );
        for path in [old, young, committed, released] {
            record_proxy_download(&pool, repo, path, "k", "m", None, None, None)
                .await
                .expect("serve records its placeholder");
        }
        upsert(
            &pool,
            repo,
            committed,
            "k",
            "m",
            5,
            Some("c5"),
            None,
            None,
            None,
        )
        .await
        .expect("commit");
        sqlx::query(
            "UPDATE proxy_cache_artifacts SET quarantine_released_at = NOW() \
             WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo)
        .bind(released)
        .execute(&pool)
        .await
        .expect("release");
        sqlx::query(
            "UPDATE proxy_cache_artifacts SET cached_at = NOW() - INTERVAL '2 hours', \
             last_accessed_at = NOW() - INTERVAL '2 hours' \
             WHERE repository_id = $1 AND path <> $2",
        )
        .bind(repo)
        .bind(young)
        .execute(&pool)
        .await
        .expect("age the rows");

        sweep_placeholders_in(
            &pool,
            std::time::Duration::from_secs(3600),
            PLACEHOLDER_SWEEP_BATCH_SIZE,
            None,
            Some(repo),
        )
        .await
        .expect("sweep");

        assert_eq!(
            catalog_paths(&pool, repo).await,
            vec![
                committed.to_string(),
                released.to_string(),
                young.to_string()
            ]
        );
        assert_eq!(download_count_by_repo(&pool, repo).await.unwrap(), 4);
        cleanup_repo(&pool, repo).await;
    }

    /// #6648: a batch smaller than what is left is repeated until nothing is
    /// left, and a lost lease stops the sweep before its next batch.
    #[tokio::test]
    async fn sweep_runs_in_batches_and_stops_on_a_lost_lease_6648() {
        let _serial = tdh::placeholder_sweep_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        for i in 0..3 {
            record_proxy_download(
                &pool,
                repo,
                &format!("b/{i}.whl"),
                "k",
                "m",
                None,
                None,
                None,
            )
            .await
            .expect("placeholder");
        }
        sqlx::query(
            "UPDATE proxy_cache_artifacts SET cached_at = NOW() - INTERVAL '30 days', \
             last_accessed_at = NOW() - INTERVAL '30 days' \
             WHERE repository_id = $1",
        )
        .bind(repo)
        .execute(&pool)
        .await
        .expect("age");
        let lost = tokio_util::sync::CancellationToken::new();
        lost.cancel();
        let hour = std::time::Duration::from_secs(3600);
        assert_eq!(
            sweep_placeholders_in(&pool, hour, 1, Some(&lost), Some(repo),)
                .await
                .expect("interrupted sweep"),
            0
        );
        assert_eq!(catalog_paths(&pool, repo).await.len(), 3);
        sweep_placeholders_in(&pool, hour, 1, None, Some(repo))
            .await
            .expect("sweep");
        assert!(catalog_paths(&pool, repo).await.is_empty());
        cleanup_repo(&pool, repo).await;
    }

    /// #6648: the serve a fill fed is attributed to its digest by the path it
    /// was served at, not by the catalog row it was linked to: that row was
    /// a placeholder, removed when an earlier fill did not commit, and the
    /// committing fill inserted a new one. On main the serve kept no digest.
    #[tokio::test]
    async fn fill_attributes_a_serve_whose_placeholder_was_removed_6648() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "simple/r/r-1.whl";
        let fill_started = chrono::Utc::now() - chrono::Duration::seconds(60);
        record_proxy_download(&pool, repo, path, "k", "m", None, None, None)
            .await
            .expect("serve");
        sqlx::query("DELETE FROM proxy_cache_artifacts WHERE repository_id = $1")
            .bind(repo)
            .execute(&pool)
            .await
            .expect("placeholder removed");
        let digest = "d".repeat(64);
        upsert(
            &pool,
            repo,
            path,
            "k",
            "m",
            9,
            Some(&digest),
            None,
            None,
            None,
        )
        .await
        .expect("commit inserts a new row");

        let attributed = attribute_fill_downloads(&pool, repo, path, &digest, fill_started)
            .await
            .expect("attribute");
        let digests: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT checksum_sha256 FROM proxy_download_statistics WHERE repository_id = $1",
        )
        .bind(repo)
        .fetch_all(&pool)
        .await
        .expect("history");
        cleanup_repo(&pool, repo).await;

        assert_eq!(attributed, 1);
        assert_eq!(digests, vec![Some(digest)]);
    }

    /// #6648: a leftover placeholder that a new serve or a new held fill
    /// (#5223) picks up keeps its `cached_at`, so the sweep must also see it
    /// as untouched. A swept held row would answer the admin release 404
    /// while its fill still runs.
    #[tokio::test]
    async fn sweep_keeps_an_old_placeholder_a_new_fill_reused_6648() {
        let _serial = tdh::placeholder_sweep_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let (served, held, idle) = ("u/served-1.whl", "u/held-1.whl", "u/idle-1.whl");
        for path in [served, held, idle] {
            record_proxy_download(&pool, repo, path, "k", "m", None, None, None)
                .await
                .expect("placeholder");
        }
        sqlx::query(
            "UPDATE proxy_cache_artifacts SET cached_at = NOW() - INTERVAL '40 minutes', \
             last_accessed_at = NOW() - INTERVAL '40 minutes' WHERE repository_id = $1",
        )
        .bind(repo)
        .execute(&pool)
        .await
        .expect("age");
        record_proxy_download(&pool, repo, served, "k", "m", None, None, None)
            .await
            .expect("a new cold serve reuses the leftover");
        mark_hold_fetching(
            &pool,
            repo,
            held,
            "k",
            "m",
            chrono::Utc::now() + chrono::Duration::days(1),
        )
        .await
        .expect("a new held fill reuses the leftover");

        sweep_placeholders_in(
            &pool,
            std::time::Duration::from_secs(660),
            PLACEHOLDER_SWEEP_BATCH_SIZE,
            None,
            Some(repo),
        )
        .await
        .expect("sweep");

        assert_eq!(
            catalog_paths(&pool, repo).await,
            vec![held.to_string(), served.to_string()]
        );
        cleanup_repo(&pool, repo).await;
    }

    /// #6648: a fill that ends without committing leaves alone a placeholder
    /// another fill of the same path touched after it ended.
    #[tokio::test]
    async fn drop_unfilled_placeholder_keeps_a_row_touched_after_the_fill_ended_6648() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = insert_repo(&pool).await;
        let path = "t/shared-1.whl";
        record_proxy_download(&pool, repo, path, "k", "m", None, None, None)
            .await
            .expect("first fill's serve");
        let ended = chrono::Utc::now() - chrono::Duration::seconds(30);
        let kept = drop_unfilled_placeholder(&pool, repo, path, ended)
            .await
            .expect("drop");
        let removed = drop_unfilled_placeholder(&pool, repo, path, chrono::Utc::now())
            .await
            .expect("drop");
        cleanup_repo(&pool, repo).await;

        assert_eq!(kept, 0, "touched after the end: another fill's row");
        assert_eq!(removed, 1);
    }
}
