-- #6457: re-drive a push that a reachable peer refused until its attempts ran out.
--
-- A peer that answers transfers with 5xx while its heartbeat stays healthy
-- (an upload path timing out, a proxy body limit, a peer recovering from an
-- outage) spends one of a task's attempts per answer, and after
-- SYNC_TASK_MAX_RETRIES the task was failed for good with nothing to re-queue
-- it once the cause cleared. The worker now schedules such a task for a
-- re-drive: `redrive_after` is when it may be re-armed with a fresh retry
-- budget, and `redrive_count` how many times that has happened, so the delay
-- doubles each time up to a cap. A delivery resets both. An item rejection
-- (checksum mismatch, occupied immutable path, quota) is never re-driven.
--
-- Additive: a NOT NULL column with a constant default and a nullable
-- timestamp, both catalog-only, no backfill and no index. A replica on the
-- previous release neither reads nor writes them. The short lock timeout
-- keeps the brief ACCESS EXCLUSIVE lock from queueing behind a long
-- `sync_tasks` reader; a busy table fails the migration fast and it is
-- retried on the next start.
SET LOCAL lock_timeout = '5s';

ALTER TABLE sync_tasks
    ADD COLUMN IF NOT EXISTS redrive_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS redrive_after TIMESTAMPTZ;

COMMENT ON COLUMN sync_tasks.redrive_count IS
    'Times this task was re-armed after a peer refused it with all attempts spent (#6457); reset by a delivery';
COMMENT ON COLUMN sync_tasks.redrive_after IS
    'When a task failed for good by peer-scoped failures may be re-armed with a fresh retry budget (#6457); NULL when it is not to be re-driven';
