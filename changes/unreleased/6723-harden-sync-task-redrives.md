---
section: Fixed
issues: [#6723, #6457]
---
- **A peer delete is not sent once a newer push of the same path has reached that peer** (#6723, #6457). Just before a delete goes out, the sync worker checks whether a push of the same path to the same peer has completed, or is in progress, since the delete was queued. If one has, the delete completes without contacting the peer, so a copy re-published in the meantime is never removed. This closes a window left by the re-drive's own checks. A delete queued ahead of a push of the same path is unaffected, because that push waits for it. A transfer that cannot reach the peer, or a task the replication filter skips, now also clears any scheduled re-drive. `SYNC_TASK_REDRIVE_BASE_SECS` and `SYNC_TASK_REDRIVE_MAX_SECS` are capped at 30 days.
