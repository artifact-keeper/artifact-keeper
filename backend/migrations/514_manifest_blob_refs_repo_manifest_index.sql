-- no-transaction
-- 514_manifest_blob_refs_repo_manifest_index.sql
-- #7346: the `oci_manifests` backfill walks one repository's manifests in
-- digest order (`repository_id = $1 AND manifest_digest > $2`). No index leads
-- with `repository_id`, so each page read the rows of every repository from
-- that digest on.
--
-- Cost: two scans of `manifest_blob_refs` under SHARE UPDATE EXCLUSIVE, which
-- blocks no reads or writes; the build first waits for transactions already
-- open on the table. An interrupted build is dropped and retried at the next
-- boot (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`).
-- Down path: drop the index by name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_mbr_repo_manifest
    ON manifest_blob_refs (repository_id, manifest_digest);
