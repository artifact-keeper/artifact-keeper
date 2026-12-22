-- no-transaction
-- 513_manifest_blob_refs_repo_blob_index.sql
-- #7346: "which manifests of this repository reference this blob". The hosted
-- blob link check, the blob candidate manifests and the proxy verdict lookup
-- of a blob filter on `(repository_id, blob_digest)`. The existing indexes
-- lead with `manifest_digest` or hold `blob_digest` alone, so a blob that many
-- images share (the `{}` config) read every repository's rows for it, or the
-- whole primary key. `manifest_digest` is last so the lookup is index-only.
--
-- Cost: two scans of `manifest_blob_refs` under SHARE UPDATE EXCLUSIVE, which
-- blocks no reads or writes; the build first waits for transactions already
-- open on the table. The index is large: 3.9 GB on a table of 19 million
-- rows. An interrupted build is dropped and retried at the next boot
-- (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`).
-- Down path: drop the index by name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_mbr_repo_blob_mf
    ON manifest_blob_refs (repository_id, blob_digest, manifest_digest);
