---
section: Fixed
issues: [#7345]
risk: low
migration: none
affects: [docker]
action_required: false
---
- **The OCI manifest backfill no longer retries stale `manifest_blob_refs` edges whose `artifacts` row is gone** (#7345). Arm 3 of the candidate scan excluded a digest only when a deleted `artifacts` row existed and no live one did, so edge rows left behind by a purge with no `artifacts` row at all stayed candidates forever: every pass read the missing body (404), logged a failure and retried, and on a 19-million-row `manifest_blob_refs` table the scan held the database. A digest without a live manifest-shaped `artifacts` row is now skipped by the candidate scan and by the insert-time re-check.
