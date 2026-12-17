-- #7233: scan result retention deletes superseded `scan_results` rows. Two
-- foreign keys point at a scan with ON DELETE SET NULL and had no index on the
-- referencing column, so every deleted scan made PostgreSQL scan the whole
-- referencing table to find rows to clear: `scan_results.source_scan_id` (a
-- dedup copy's source, migration 318) and `cve_history.scan_result_id`.
-- Migrations 485 and 486 build those indexes CONCURRENTLY.
--
-- This file clears a leftover of either index from a concurrent build attempted
-- outside the migrator (by hand, from the online-migrations runbook, and
-- cancelled). It runs once and is then recorded, so it does NOT clean up after
-- a failed 485 or 486: migration_repair::repair_invalid_concurrent_indexes
-- does, through CONCURRENT_INDEX_MIGRATIONS. On a normal upgrade neither index
-- exists and these statements only touch the catalogue.
DROP INDEX IF EXISTS idx_scan_results_source_scan_id;
DROP INDEX IF EXISTS idx_cve_history_scan_result_id;
