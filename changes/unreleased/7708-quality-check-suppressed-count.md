---
section: Fixed
issues: [#7708]
risk: low
migration: none
affects: [api, web-ui]
action_required: false
---
- **A quality check result says how many of its issues are suppressed** (#7708). After an issue was suppressed, the check still reported only the old counts, while the artifact health no longer counted the issue, and nothing in the list explained the difference. `GET /api/v1/quality/checks`, `GET /api/v1/quality/checks/{id}` and `GET /api/v1/admin/quality-checks` now return `suppressed_count` next to `issues_count`. The existing counts are unchanged: they stay the result of the check.
