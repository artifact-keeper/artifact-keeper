---
section: Fixed
issues: [#7346]
risk: low
migration: online
affects: [docker, database]
action_required: false
---
- **Repository-scoped OCI lookups no longer read the whole `manifest_blob_refs` table** (#7346). No index on `manifest_blob_refs` led with the repository, and `oci_tags` and `oci_manifest_refs` had none on repository and digest, so on a large registry a blob `HEAD` or one page of the manifest backfill could take minutes. Migrations 513 to 516 add those indexes.
  They are built concurrently, so reads and writes continue, but the backend finishes migrations before it serves. On a table of 19 million rows the largest index took 5 to 15 minutes to build and 3.9 GB on disk, and the builds together needed roughly 6 to 9 GB free. To keep that out of the upgrade, create the indexes beforehand with the statements in the migration files: a valid index with the same name is kept and the migration does nothing. Suggested and measured by @inspired-geek.
