-- 488_api_token_parent.sql
-- GHSA-756c-4f93-5cmr: an API token minted with another API token as the
-- presenting credential records that token as its parent, so revoking the
-- parent revokes it too (`auth_service::revoke_descendants`).
--
-- Additive: every existing row keeps NULL (no recorded parent, so nothing
-- about it changes, and no backfill is possible: the presenting credential
-- of an existing token was never recorded).
--
-- Cost: not catalog-only. The file runs in one transaction that holds an
-- ACCESS EXCLUSIVE lock on `api_tokens` until it commits. ADD COLUMN of a
-- nullable column with no default is a catalog change, and Postgres skips
-- validating a foreign key added with such a column (every value is NULL),
-- so the one full scan of the table is the partial index build, which runs
-- under that lock. Token reads and writes wait for that time, which grows
-- with the row count (`api_tokens` keeps revoked and non-expiring rows, for
-- example one per image build). The index is not built CONCURRENTLY: that
-- needs its own `-- no-transaction` migration (one statement per file, see
-- `migration_safety`) and an entry in
-- `migration_repair::CONCURRENT_INDEX_MIGRATIONS`; every existing row is
-- NULL, so the partial index starts empty. `lock_timeout` makes the
-- migration give up after 10 s behind a long transaction holding a lock on
-- `api_tokens` (a running backup export, for instance) rather than queue
-- token traffic behind it; startup then fails and a supervisor restart retries.
-- On a large token table, upgrade at a quiet time and not during a backup.
--
-- ON DELETE SET NULL: a parent row that is deleted (its user deleted, or an
-- expired row cleaned up) leaves its children unlinked rather than deleting
-- them.
SET LOCAL lock_timeout = '10s';

ALTER TABLE api_tokens
    ADD COLUMN parent_token_id UUID REFERENCES api_tokens(id) ON DELETE SET NULL;

CREATE INDEX idx_api_tokens_parent_token_id
    ON api_tokens (parent_token_id)
    WHERE parent_token_id IS NOT NULL;
