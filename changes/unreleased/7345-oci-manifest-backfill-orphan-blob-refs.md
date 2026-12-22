---
section: Fixed
issues: [#7345]
risk: low
migration: none
affects: [docker]
action_required: false
---
- **The OCI manifest backfill no longer retries stale `manifest_blob_refs` edges whose `artifacts` row is gone** (#7345). Arm 3 of the candidate scan excluded a digest only when a deleted `artifacts` row existed and no live one did, so edge rows left behind by a purge with no `artifacts` row at all stayed candidates forever: every pass read the missing body (404), logged a failure and retried, and on a 19-million-row `manifest_blob_refs` table the scan held the database. For a sha256 digest, the edge-only arm of the candidate scan and insert-time re-check now requires a live `artifacts` row with the matching checksum in the same repository, regardless of its path.

  **Upgrade note:** Migration 268 shipped in 1.11.0. A tag overwritten before migration 268 can leave its old digest with edge rows and an existing body but no live artifact row matching the checksum. Such an edge-only digest is no longer a backfill candidate. Direct upgrades from 1.10 or earlier to this release are not supported; upgrade through 1.12 first so that its backfill can record those manifests.
