-- no-transaction
-- 450_build_artifacts_artifact_id_index.sql
-- #6098: an artifact purge sets `build_artifacts.artifact_id` (449) to NULL
-- through its foreign key, and this partial index keeps that lookup off a
-- scan of every build artifact. Only linked rows are indexed.
--
-- Cost: two scans of `build_artifacts` under SHARE UPDATE EXCLUSIVE, which
-- blocks no reads or writes; the build first waits for transactions already
-- open on the table. An interrupted build is dropped and retried at the next
-- boot (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`). Down
-- path: drop the index by name.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_build_artifacts_artifact_id
    ON build_artifacts (artifact_id)
    WHERE artifact_id IS NOT NULL;
