-- 496_proxy_cache_revalidations.sql
-- #7443: freshness of a proxy-cache entry that upstream confirmed unchanged.
--
-- A revalidation that gets a 304, a refill that gets the bytes the cache
-- already holds, and the renewal of a negative-cache marker after another
-- upstream 404 used to rewrite the entry's `__cache_meta__.json` (a refill
-- the body too) only to move its expiry. On a versioned bucket each rewrite
-- kept one more noncurrent version, until the store refused writes to the
-- key. The new freshness is now recorded in the database instead:
--
--   * `proxy_cache_artifacts.revalidated_at` / `revalidated_until`: when
--     upstream last confirmed the entry's bytes, and the expiry the sidecar
--     would have carried. A new cache write resets both to NULL;
--   * `proxy_cache_negative_renewals`: the same for a negative marker, which
--     has no catalog row. A row whose `negative_until` has passed changes
--     nothing a read decides, so the hourly placeholder sweep deletes it.
--
-- A sidecar read uses a record only when the sidecar has expired and the
-- record is newer than its `cached_at` (and, for bytes, has its checksum).
--
-- Expand only: two nullable columns (catalogue-only on PG 11+, existing rows
-- read as never revalidated) and a new, empty table. Catalog rows are found
-- by the existing `idx_proxy_cache_storage_key`. A replica on the previous
-- release neither reads nor writes them. The short lock timeout keeps the
-- brief ACCESS EXCLUSIVE lock on `proxy_cache_artifacts` from queueing behind
-- a long reader; a busy table fails the migration fast and it is retried on
-- the next start. Down path: drop the table and both columns.
SET LOCAL lock_timeout = '5s';

ALTER TABLE proxy_cache_artifacts
    ADD COLUMN IF NOT EXISTS revalidated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS revalidated_until TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS proxy_cache_negative_renewals (
    metadata_key TEXT PRIMARY KEY,
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    renewed_at TIMESTAMPTZ NOT NULL,
    negative_until TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_proxy_cache_negative_renewals_repository
    ON proxy_cache_negative_renewals (repository_id);

CREATE INDEX IF NOT EXISTS idx_proxy_cache_negative_renewals_until
    ON proxy_cache_negative_renewals (negative_until);
