-- no-transaction
-- 515_oci_tags_repo_manifest_index.sql
-- #7346: "is this digest tagged in this repository", asked by manifest
-- deletes, the `oci_manifests` backfill and its stale scan. The existing
-- indexes give one repository's tags by name, or a digest's tags in every
-- repository.
--
-- Cost: two scans of `oci_tags` under SHARE UPDATE EXCLUSIVE, which blocks no
-- reads or writes; the build first waits for transactions already open on the
-- table. An interrupted build is dropped and retried at the next boot
-- (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`).
-- Down path: drop the index by name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_oci_tags_repo_manifest
    ON oci_tags (repository_id, manifest_digest);
