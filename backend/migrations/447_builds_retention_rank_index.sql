-- no-transaction
-- 447_builds_retention_rank_index.sql
-- #6099: the `build_retention_keep_last` pass keeps the newest builds of each
-- build name and owner. It walks one (name, created_by) group at a time, newest
-- first, and this index serves that walk without sorting the table.
--
-- Cost: two scans of `builds` under SHARE UPDATE EXCLUSIVE, which blocks no
-- reads or writes; the build first waits for transactions already open on the
-- table. An interrupted build is dropped and retried at the next boot
-- (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`). Down path:
-- drop the index by name; nothing in 1.12 uses it.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_builds_name_owner_created
    ON builds (name, created_by, created_at DESC, id DESC);
