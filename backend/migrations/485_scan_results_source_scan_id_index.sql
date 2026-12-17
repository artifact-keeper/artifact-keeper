-- no-transaction
-- #7233: the index behind `scan_results_source_scan_id_fkey ... ON DELETE SET
-- NULL` (migration 318). Deleting a scan result (scan result retention, an
-- artifact purge, a repository delete) clears the link on every dedup copy of
-- it; without this index each deleted scan was a sequential scan of
-- `scan_results`. Partial: only dedup copies carry a source.
--
-- CONCURRENTLY so the build never blocks scan writers (one table scan under
-- SHARE UPDATE EXCLUSIVE). A build that fails part-way is repaired at startup
-- (CONCURRENT_INDEX_MIGRATIONS) and re-runs.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_scan_results_source_scan_id
    ON scan_results (source_scan_id)
    WHERE source_scan_id IS NOT NULL;
