-- 502_sync_tasks_content_sha256.sql
-- GHSA-xw43-jwp7-mv8q: which bytes a sync task is about.
--
-- A push records the SHA-256 it delivered to the peer, and a retraction (the
-- removal of a rejected artifact from a peer) the SHA-256 the peer is to
-- remove. The artifact row cannot say either: an OCI tag that moves and a
-- re-upload to a versioned path give the same row another checksum.
--
-- Expand-only: one nullable column, no default, no backfill. NULL on a push
-- means it was delivered before this column existed, or sent nothing. A replica
-- on the previous release neither reads nor writes it. The short lock timeout
-- keeps the brief ACCESS EXCLUSIVE lock from queueing behind a long
-- `sync_tasks` reader.
SET LOCAL lock_timeout = '5s';

ALTER TABLE sync_tasks
    ADD COLUMN IF NOT EXISTS content_sha256 CHAR(64);

COMMENT ON COLUMN sync_tasks.content_sha256 IS
    'SHA-256 a push last delivered to the peer, or that a retraction removes from it; NULL when not recorded';
