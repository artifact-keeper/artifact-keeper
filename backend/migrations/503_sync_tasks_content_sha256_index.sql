-- no-transaction
-- 503_sync_tasks_content_sha256_index.sql
-- GHSA-xw43-jwp7-mv8q: finds the pushes that delivered a rejected SHA-256,
-- which the sync worker looks for on every stale-peer check. Partial: most
-- tasks of an upgraded installation have none.
--
-- Cost: two scans of `sync_tasks` under SHARE UPDATE EXCLUSIVE, which blocks
-- no reads or writes. An interrupted build is dropped and retried at the next
-- boot (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`).
-- Down path: drop the index by name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_sync_tasks_content_sha256
    ON sync_tasks (content_sha256)
    WHERE content_sha256 IS NOT NULL;
