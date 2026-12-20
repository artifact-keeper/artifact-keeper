---
section: Fixed
issues: [#7360]
risk: low
migration: none
affects: [docker]
action_required: false
---
- **A hosted blob read no longer scans `manifest_blob_refs` when the image already links the blob** (#7360). `blob_link_state` answered `blob_exists`, `linked` and `referenced` in one query whose third `EXISTS` walked `manifest_blob_refs` for every blob `HEAD`/`GET`, although the caller returns on `!blob_exists || linked` before it reads `referenced`. On a repository with 19.2 million `manifest_blob_refs` rows and no `repository_id`-leading index that lookup scanned the whole table (2–170 s in production, `context deadline exceeded` in clients). The referenced check is now a second query that runs only for an existing, unlinked blob; the observable behaviour of the scope gate is unchanged.
