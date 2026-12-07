---
section: Fixed
issues: [#6659]
---
- **Daily metric snapshots no longer accumulate for ever** (#6659). The analytics snapshot job adds one `storage_metrics` row a day and one `repository_metrics` row per repository a day, and nothing deleted them. A scheduled pass now deletes snapshots older than `METRICS_SNAPSHOT_RETENTION_DAYS` (default 400 days; zero, or a value that is not a number, keeps every snapshot), daily, on one replica, in batches of 5000 rows. See `docs/operations/metrics-snapshot-retention.md`.

  Upgrade note: on upgrade, snapshots older than 400 days are deleted on the first pass; set `METRICS_SNAPSHOT_RETENTION_DAYS=0` beforehand to keep them.
