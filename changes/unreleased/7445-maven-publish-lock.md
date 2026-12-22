---
section: Fixed
issues: [#7445]
risk: low
migration: none
affects: [maven]
action_required: false
---
- **Maven uploads no longer wait indefinitely for a busy publish key** (#7445). If another publish holds the same key for more than 10 seconds, or PostgreSQL's shorter `lock_timeout` expires first, the upload returns HTTP 503 with `Retry-After`. The limit applies only to lock acquisition.
