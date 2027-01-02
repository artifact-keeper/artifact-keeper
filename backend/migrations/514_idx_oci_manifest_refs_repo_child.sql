-- no-transaction
-- #7346: Check child references for a manifest in one repository.
-- Two table scans, allowing concurrent writes. Reserve space for the index,
-- temporary files and WAL. Startup repair handles interrupted builds.
-- Down path: DROP INDEX CONCURRENTLY IF EXISTS idx_oci_manifest_refs_repo_child
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_oci_manifest_refs_repo_child
    ON oci_manifest_refs (repository_id, child_digest);
