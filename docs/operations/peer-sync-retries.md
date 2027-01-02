# Peer sync retries

The sync worker pushes queued artifacts to every subscribed peer, one row in
`sync_tasks` per artifact and peer. How a failed transfer is counted depends on
what failed.

| Failure | Counts against the task | Charged to the peer |
|---|---|---|
| The peer answered with an error (5xx, 401, a timeout or reset after the request was sent) | one attempt of `SYNC_TASK_MAX_RETRIES` (default 3); the task is failed after the last and re-driven later (#6457) | backoff, `consecutive_failures`, demotion to `degraded` |
| The peer refused this one artifact (checksum mismatch, immutable path taken, quota) | failed for good at once | `transfer_failures_total` only |
| The peer cannot remove a rejected artifact yet (it runs an older release, its API key may not delete, or the artifact is released and the key is not an administrator's) | failed at once and re-driven later; after 30 re-drives a released artifact is given up | `transfer_failures_total` only |
| No connection was made (refused, connect timeout, name resolution, TLS handshake) | no attempt (#6134), within `SYNC_TASK_UNREACHABLE_MAX_SECS` | backoff, `consecutive_failures`, demotion to `degraded` |

A failed task with attempts left is retried once its peer is `online` (or
`syncing`) and out of backoff. A write made as its peer drops off the network
therefore waits out the outage and is delivered after the heal, instead of
spending its attempts before the peer is marked down.

A task whose attempts ran out on answered errors (not an item rejection) is
re-driven (#6457): this covers a peer whose heartbeat stays healthy while it
refuses transfers, such as an upload path timing out, a proxy body limit or a
peer recovering from an outage. The task stays `failed`, and
`sync_tasks.redrive_after` is set `SYNC_TASK_REDRIVE_BASE_SECS` (default one
hour) ahead. Once that time passes and the peer is `online` and out of
backoff, the task gets a fresh retry budget. Each further re-drive of the same
task waits twice as long, up to `SYNC_TASK_REDRIVE_MAX_SECS` (default 24
hours), so a peer that keeps refusing costs at most `SYNC_TASK_MAX_RETRIES`
attempts per task per wait. A delivery resets the wait. An item rejection is
never re-driven. A delete is re-driven only while its path is still gone on
this instance and no push of that path to the peer has completed since the
delete was queued, so a path re-published in the meantime is never removed
from the peer. The same push check runs again just before a re-driven delete
is sent: a re-driven delete superseded by such a push completes without
contacting the peer. A delete queued again (a new trash, a purge, or a sync
policy dropping the peer from the artifact's scope) starts over as a
first-time delete and is always sent.

A peer that answers `401` no longer accepts this instance's API key. Re-drives
keep failing until it does: re-register the peer with a valid key.

Unreachable attempts are bounded in time, not in count. The first unreachable
failure of a task stamps `sync_tasks.unreachable_since`. A delivery, an
answered failure or a re-queue clears it. If the peer is still unreachable
more than `SYNC_TASK_UNREACHABLE_MAX_SECS` later (default `86400`, 24 hours,
minimum `60`), the next attempt fails the task for good. Its `error_message`
then starts with `peer unreachable for more than <N> s:`. This covers a peer
that looks online but never accepts a connection from this instance: a
one-way firewall, a certificate this side refuses, or an unreachable scored
endpoint.

A push task that has failed for good, its attempts spent, is re-armed at once
with a fresh retry budget by the next whole-repository pass for its
subscription: run-now (`POST /api/v1/peers/{id}/repositories/{repo_id}/sync`)
or the scheduled pass of a `mirror` subscription (#6638). The pass also clears
any re-drive scheduled for it. Fix the cause, then run one, rather than wait
for the re-drive. A failed task with attempts left, and pending, in-progress
and completed tasks are left as they are. An artifact the peer
keeps refusing is tried again once per pass. Changing the artifact also
re-queues its task.

## Metrics

| Metric | Type | Labels | Incremented when |
|---|---|---|---|
| `ak_sync_task_unreachable_failures_total` | counter | `outcome` = `retrying` or `exhausted` | a transfer could not reach its peer; `exhausted` when that failure made the task permanently failed because of `SYNC_TASK_UNREACHABLE_MAX_SECS` |
| `ak_sync_task_redrives_total` | counter | none | a task whose attempts ran out on answered errors was re-armed with a fresh retry budget (#6457) |

A steadily rising `retrying` count with peers shown `online` means this
instance cannot connect to a peer that is otherwise healthy.

Per-peer state, queue depth and lag are in [replication metrics](replication-metrics.md).

## Settings

| Variable | Default | Effect |
|---|---|---|
| `SYNC_TASK_MAX_RETRIES` | `3` | answered failed attempts before a task is failed for good |
| `SYNC_TASK_RETRY_BACKOFF_BASE_SECS`, `SYNC_TASK_RETRY_BACKOFF_MAX_SECS` | `300`, `300` | peer backoff after a failed transfer |
| `SYNC_TASK_UNREACHABLE_MAX_SECS` | `86400` | how long a task may keep failing to reach its peer |
| `SYNC_TASK_REDRIVE_BASE_SECS` | `3600` | wait before the first re-drive of a task whose attempts ran out on answered errors (`60` to `2592000`, 30 days) |
| `SYNC_TASK_REDRIVE_MAX_SECS` | `86400` | longest wait between re-drives of one task (the base to `2592000`, 30 days) |
