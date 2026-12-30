---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [pypi, npm, remote, virtual, quarantine]
action_required: false
---
- **The age gate no longer answers a withheld version with a stored version that is itself rejected or held** (#7524, GHSA-gg5c-9gc9-j3r4). A PyPI or npm Remote can answer a too-young version with the newest older version it has stored. That choice ignored the stored version's own quarantine state and scan policy; it now passes over a version that may not be downloaded, takes the next older one, and answers `451` when none is left. Where a scan policy is enabled it checks the 20 newest stored files at most.
