-- no-transaction
-- 478_proxy_cache_placeholder_index.sql
-- #6648: the hourly sweep deletes the catalog placeholders (`size_bytes = 0`,
-- `checksum_sha256 IS NULL`) of proxy-cache fills that never committed, oldest
-- first. Placeholders are the fills in flight plus those leftovers, a tiny
-- fraction of the cache, so the partial index stays small and the sweep reads
-- only them instead of the whole table every hour.
--
-- Cost: two scans of `proxy_cache_artifacts` under SHARE UPDATE EXCLUSIVE,
-- which blocks no reads or writes; the build first waits for transactions
-- already open on the table. An interrupted build is dropped and retried at
-- the next boot (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`).
-- Down path: drop the index by name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_proxy_cache_placeholders
    ON proxy_cache_artifacts (cached_at)
    WHERE size_bytes = 0 AND checksum_sha256 IS NULL;
