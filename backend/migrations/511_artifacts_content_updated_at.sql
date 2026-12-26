-- 511_artifacts_content_updated_at.sql
-- artifact-keeper-web#1042: when an artifact's bytes were last replaced in place
--
-- A delete only soft-deletes the row and the next upload to the same path
-- brings it back through `ON CONFLICT (repository_id, path) DO UPDATE`, so a
-- replaced artifact kept its id, `created_at` and download history and looked
-- unchanged. `updated_at` is no help, deletes, renames and quarantine changes
-- move it too. The in-place writers now set `content_updated_at` when the
-- stored SHA-256 changes, and nothing else touches it
--
-- NULL means the bytes are the ones first stored at this path, or the row was
-- last replaced before this migration
--
-- Additive: a nullable column, catalog-only, no backfill and no index. A
-- replica on the previous release neither reads nor writes it, a replacement
-- it handles during a rolling upgrade is not recorded. The short lock timeout
-- keeps the brief ACCESS EXCLUSIVE lock from queueing behind a long reader,
-- a busy table fails the migration fast and it is retried on the next start
SET LOCAL lock_timeout = '5s';

ALTER TABLE artifacts
    ADD COLUMN IF NOT EXISTS content_updated_at TIMESTAMPTZ;

COMMENT ON COLUMN artifacts.content_updated_at IS
    'When an upload last replaced this row''s bytes in place, set only when checksum_sha256 changes (artifact-keeper-web#1042); NULL when never replaced';
