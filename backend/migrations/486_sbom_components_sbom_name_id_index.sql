-- no-transaction
-- 486_sbom_components_sbom_name_id_index.sql
-- Serves the paged component listing (`WHERE sbom_id = $1 ORDER BY name, id
-- LIMIT/OFFSET`): the existing `idx_sbom_components_sbom_id` forces a sort of
-- every component of the SBOM for each page, this one returns them in order.
--
-- Cost: two scans of `sbom_components` under SHARE UPDATE EXCLUSIVE, which
-- blocks no reads or writes. An interrupted build is dropped and retried at
-- the next boot (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`).
-- Down path: drop the index by name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_sbom_components_sbom_name_id
    ON sbom_components (sbom_id, name, id);
