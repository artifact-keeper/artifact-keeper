---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [remote, scanning]
action_required: false
---
- **A scan-on-proxy result no longer overwrites a stricter verdict that another scan recorded for the same content while it ran** (#7524, GHSA-2xfj-8q83-2ccv). Verdicts are shared by all repositories and replicas, so a slower scan could turn a blocking verdict into a clean one everywhere. Such a scan is now inconclusive: under `fail_closed` the pull is refused as pending, and the next pull uses the stored verdict. A result that blocks at least as severely is still recorded. This covers image scans, queued scans and the re-grade after a scanner database update; the scan of a single file has its own entry.
