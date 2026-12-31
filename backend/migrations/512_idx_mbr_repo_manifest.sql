-- no-transaction
-- #7346: Resolve the blobs of a manifest during backfill and reconciliation.
-- Two table scans, allowing concurrent writes. Reserve space for the index,
-- temporary files and WAL. Startup repair handles interrupted builds.
-- Down path: DROP INDEX CONCURRENTLY IF EXISTS idx_mbr_repo_manifest
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_mbr_repo_manifest
    ON manifest_blob_refs (repository_id, manifest_digest);
