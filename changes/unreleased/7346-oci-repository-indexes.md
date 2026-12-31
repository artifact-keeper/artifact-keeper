---
section: Changed
issues: [#7346]
risk: low
migration: online
affects: [docker, database]
action_required: false
---
- **OCI manifest and blob lookups now have repository-leading indexes** (#7346). Four online index builds run during upgrade. Large registries should allow extra time and disk space for the indexes, temporary files and WAL.
