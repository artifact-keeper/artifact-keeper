---
section: Fixed
issues: [#7701]
risk: low
migration: none
affects: [scanning, api]
action_required: false
---
- **Total Scans on the security dashboard no longer counts the scans of deleted artifacts** (#7701). `total_scans` in `GET /api/v1/security/dashboard` counted every stored scan, while the scan list leaves out artifacts in the trash, so the two numbers differed after a delete. Both now count the same scans. The number drops after the upgrade if scanned artifacts are in the trash.
