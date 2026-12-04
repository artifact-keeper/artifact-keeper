---
section: Fixed
issues: [#6638]
---
- **Run-now and the scheduled `mirror` pass now re-deliver an artifact whose push task failed for good** (#6638). Both queue tasks with one statement, which skipped any artifact that already had a task for the peer, including a `failed` one. A push that had spent its attempts, been refused by the peer, or passed `SYNC_TASK_UNREACHABLE_MAX_SECS` therefore stayed undelivered after the cause was fixed: run-now answered `tasks_queued: 0`. A pass now re-arms each push task that failed for good (its attempts spent) with a fresh retry budget and counts it in `tasks_queued`. A failed task with attempts left stays with the worker's own retry, and pending, in-progress and completed tasks are untouched, so repeating a pass re-arms nothing new. An artifact the peer keeps refusing is tried again once per pass.
