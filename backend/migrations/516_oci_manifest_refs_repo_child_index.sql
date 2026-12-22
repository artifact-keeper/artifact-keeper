-- no-transaction
-- 516_oci_manifest_refs_repo_child_index.sql
-- #7346: "is this manifest a child of an index in this repository", asked by
-- repository-scoped reads and deletes. `idx_oci_manifest_refs_child` finds a
-- child's parents in every repository.
--
-- Cost: two scans of `oci_manifest_refs` under SHARE UPDATE EXCLUSIVE, which
-- blocks no reads or writes; the build first waits for transactions already
-- open on the table. An interrupted build is dropped and retried at the next
-- boot (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`).
-- Down path: drop the index by name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_oci_manifest_refs_repo_child
    ON oci_manifest_refs (repository_id, child_digest);
