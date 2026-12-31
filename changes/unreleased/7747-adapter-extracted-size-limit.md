---
section: Security
issues: [#7747]
risk: low
migration: none
affects: [scanning]
action_required: false
---
- **`SCANNER_FS_MAX_UPLOAD_BYTES` now also limits the files the scanner adapter extracts** (#7747). An upload whose files add up to more than the limit is answered `413`, like an archive over the limit.
