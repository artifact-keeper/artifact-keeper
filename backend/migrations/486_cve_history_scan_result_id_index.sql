-- no-transaction
-- #7233: the index behind `cve_history.scan_result_id REFERENCES
-- scan_results(id) ON DELETE SET NULL` (migration 045). Without it every
-- deleted scan result was a sequential scan of `cve_history`.
--
-- CONCURRENTLY so the build never blocks CVE history writers. A build that
-- fails part-way is repaired at startup (CONCURRENT_INDEX_MIGRATIONS) and
-- re-runs.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cve_history_scan_result_id
    ON cve_history (scan_result_id)
    WHERE scan_result_id IS NOT NULL;
