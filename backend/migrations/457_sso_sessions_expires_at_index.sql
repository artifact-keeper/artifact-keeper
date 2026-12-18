-- no-transaction
-- 457_sso_sessions_expires_at_index.sql
-- #6657 follow-up: the scheduled SSO session cleanup deletes expired
-- `sso_sessions` rows in batches (`WHERE expires_at < NOW() LIMIT n`). Without
-- an index each batch scans the table; with it a batch reads what it deletes.
--
-- Cost: two scans of `sso_sessions` under SHARE UPDATE EXCLUSIVE, which blocks
-- no reads or writes; the build first waits for transactions already open on
-- the table. An interrupted build is dropped and retried at the next boot
-- (registered in `migration_repair::CONCURRENT_INDEX_MIGRATIONS`). Down path:
-- drop the index by name; nothing depends on it for correctness.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_sso_sessions_expires_at
    ON sso_sessions (expires_at);
