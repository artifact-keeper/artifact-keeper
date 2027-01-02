-- no-transaction
-- #7346: Find candidate manifests for one blob without walking unrelated repositories.
-- Two table scans, allowing concurrent writes. Reserve space for the index,
-- temporary files and WAL. Startup repair handles interrupted builds.
-- Down path: DROP INDEX CONCURRENTLY IF EXISTS idx_mbr_repo_blob_mf
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_mbr_repo_blob_mf
    ON manifest_blob_refs (repository_id, blob_digest, manifest_digest);
