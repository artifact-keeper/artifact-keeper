-- no-transaction
-- 484_scan_results_source_scan_id_index.sql
-- #7233: the index behind `scan_results_source_scan_id_fkey ... ON DELETE SET
-- NULL` (migration 318). Deleting a scan result (scan result retention, an
-- artifact purge, a repository delete) clears the link on every dedup copy of
-- it; without this index each deleted scan was a sequential scan of
-- `scan_results`. Partial: only dedup copies carry a source.
--
-- Cost: two scans of `scan_results` under SHARE UPDATE EXCLUSIVE, which blocks
-- no reads or writes; the build first waits for transactions already open on
-- the table. An interrupted build is dropped and retried at the next boot
-- (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`).
-- Down path: drop the index by name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_scan_results_source_scan_id
    ON scan_results (source_scan_id)
    WHERE source_scan_id IS NOT NULL;
