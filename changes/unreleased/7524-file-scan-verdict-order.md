---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [remote, scanning]
action_required: false
---
- **A scan-on-proxy scan of a single file no longer drops its result when a weaker verdict was recorded for the same content while it ran** (#7524, GHSA-2xfj-8q83-2ccv). With the scan queue off, which is the default, any verdict that another replica recorded meanwhile stood, so a finding could be lost to a clean result. The two are now compared as for image scans and queued scans: the one that blocks more severely is kept. Under `fail_closed` the pull that waited for the scan gets the result of its own scan, and `423` only when the other verdict is stricter. Before, it got `423` in every such case, also when both scans found the file clean.
