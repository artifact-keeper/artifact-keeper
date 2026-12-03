# Metric snapshot retention

The analytics trend views read daily snapshots: one `storage_metrics` row per
day for the instance and one `repository_metrics` row per repository per day,
captured by the hourly metrics-snapshot job. Nothing deleted them, so both
tables grew for as long as the instance ran; an instance with 2,000
repositories added about 730,000 `repository_metrics` rows a year (#6659).

| Variable | Default | Meaning |
|---|---|---|
| `METRICS_SNAPSHOT_RETENTION_DAYS` | `400` | Delete snapshots dated more than this many days ago. Zero, negative or a value that is not a number (such as `off` or `400d`) keeps every snapshot: the job does not run, and a value that is not a number is logged as a warning. A value above 365000 is lowered to it. |

The pass runs once a day on one replica at a time (scheduler lease
`metrics_snapshot_retention`, renewed while the pass runs) and deletes in
batches of 5000 rows, oldest first, one short statement each, through the
index on `snapshot_date`. A pass that deletes anything logs one
`Metric snapshot retention pass` line with the rows it removed.

What the period costs: storage and repository trend charts cannot reach back
further than the period. The default keeps more than a year; raise it, or set
`0`, if you report on longer trends.

The storage growth summary (`GET /api/v1/admin/analytics/storage/growth`)
compares the last snapshot on or before the start of the requested window with
the last one on or before its end. For a window that starts before the oldest
kept snapshot there is no start snapshot, and the summary counts from zero, so
it reports the instance's whole current storage and artifact count as growth.
Ask for windows inside the retention period.

## Upgrading

Existing deployments lose snapshots older than 400 days on the first pass
after the upgrade. To keep them, set `METRICS_SNAPSHOT_RETENTION_DAYS=0` (or a
longer period) before upgrading.
