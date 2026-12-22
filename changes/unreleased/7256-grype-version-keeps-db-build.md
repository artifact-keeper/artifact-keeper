---
section: Fixed
issues: [#7256]
risk: low
migration: none
affects: [scanning]
action_required: false
---
- **A failed `grype db status` probe no longer makes every cached proxy verdict stale for an hour** (#7256). The grype version token (`grype-<cli>+db-<date>`) fell back to the bare `grype-<cli>` when the DB probe timed out, and that token was cached for an hour. It never matches a stored `+db-<date>` token, so every cached verdict read as stale and each pull scanned again, inline on a `fail_closed` repository, where enough concurrent pulls got `423 scan_pending`. The CLI version and the DB date are now cached separately: a failed DB probe keeps the last date the process saw and is retried after 60 seconds.
