---
section: Changed
issues: [#6993]
risk: low
migration: online
affects: [database]
action_required: false
---
- **The duplicate index on `artifacts (repository_id, path)` is dropped** (#6993). Migration 004 created both the unique index behind `UNIQUE(repository_id, path)` and a plain `idx_artifacts_repo_path` with the same definition. The plain copy answered no query the unique index cannot, and cost about 110 MB of disk per million artifacts plus a second index write on every upload. Migration 469 drops it with `DROP INDEX CONCURRENTLY`, which does not block reads or writes; it waits for transactions already open on `artifacts`, so the first boot after the upgrade can pause on a long-running one.
