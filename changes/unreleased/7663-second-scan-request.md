---
section: Fixed
issues: [#7663]
risk: low
migration: none
affects: [scanning]
action_required: false
---
- **Asking for a scan of an artifact that is already being scanned no longer leaves scan rows that later turn into failures** (#7663). With the scan queue on (`SCAN_QUEUE_ENABLED=true`), the second request created scan rows that no worker would finish: one for each scanner that had not recorded a result to reuse, and one for every scanner with `bypass_dedup`. After 30 minutes they were marked failed, which lowered the repository's grade and, under a policy with `block_on_fail`, could refuse a clean artifact. A second forced request before the first had started left the first request's rows behind in the same way.

  A request made while a scan runs now creates nothing. It answers `artifacts_queued: 0` and returns the ids of the running scan. A request made while a scan is waiting joins it and returns the same ids, and the scan is forced if either request asked for that. An artifact that already has such a failed row is cleared by a new scan.
