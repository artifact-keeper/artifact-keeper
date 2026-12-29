---
section: Security
issues: [#7242]
risk: low
migration: none
affects: [remote, scanning]
action_required: false
---
- **A clean rescan can no longer clear a vulnerable proxy scan verdict whose component count was never recorded** (#7242, GHSA-59r3-w7wc-7j42). Stored verdicts from before component counts were recorded, or from a scan whose engine reported no catalog, had a missing count that the rescan rule read as zero, so a clean rescan that cataloged nothing could replace them. A missing stored count is now unknown: a clean rescan must report a non-empty catalog before it can replace such a verdict.
