-- no-transaction
-- 485_cve_history_scan_result_id_index.sql
-- #7233: the index behind `cve_history.scan_result_id REFERENCES
-- scan_results(id) ON DELETE SET NULL` (migration 045). Without it every
-- deleted scan result was a sequential scan of `cve_history`.
--
-- Cost: two scans of `cve_history` under SHARE UPDATE EXCLUSIVE, which blocks
-- no reads or writes. An interrupted build is dropped and retried at the next
-- boot (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`).
-- Down path: drop the index by name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cve_history_scan_result_id
    ON cve_history (scan_result_id)
    WHERE scan_result_id IS NOT NULL;
