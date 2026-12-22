---
section: Fixed
issues: [#7346]
risk: low
migration: online
affects: [docker, database]
action_required: false
---
- **Repository-scoped OCI lookups no longer read the whole `manifest_blob_refs` table** (#7346). No index on `manifest_blob_refs` led with the repository, and `oci_tags` and `oci_manifest_refs` had none on repository and digest, so on a large registry a blob `HEAD` or one page of the manifest backfill could take minutes. Migrations 513 to 516 add those indexes.
  They are built concurrently, so reads and writes continue, but the backend finishes migrations before it serves. On a table of 19 million rows the largest index took 5 to 15 minutes to build and 3.9 GB on disk, and the builds together needed roughly 6 to 9 GB free. With more than a few million rows in `manifest_blob_refs`, create the indexes before the upgrade with the statements in the migration files, in a session without a lock or statement timeout: a valid index with the same name is kept and the migration does nothing.
  Otherwise the upgrade can fail to start. Migrations, `artifact-keeper db-migrate` included, wait at most 5 minutes for a lock, which a long-running query can use up, and give one statement at most 30 minutes. An index build that hits either limit starts from the beginning on the next attempt. A backend that is still building when its startup probe gives up is restarted. Suggested and measured by @inspired-geek.
