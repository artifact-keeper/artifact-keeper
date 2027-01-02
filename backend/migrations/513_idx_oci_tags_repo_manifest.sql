-- no-transaction
-- #7346: Find all tags for a manifest within one repository.
-- Two table scans, allowing concurrent writes. Reserve space for the index,
-- temporary files and WAL. Startup repair handles interrupted builds.
-- Down path: DROP INDEX CONCURRENTLY IF EXISTS idx_oci_tags_repo_manifest
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_oci_tags_repo_manifest
    ON oci_tags (repository_id, manifest_digest);
