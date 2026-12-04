# Health log retention

The health monitor probes the database, storage and every configured
dependency (scanner adapter, Trivy, OpenSearch, OpenSCAP, Dependency-Track)
once a minute and writes one `service_health_log` row per probe. Until this change
nothing ever deleted those rows, so the table grew by at least 2,880 rows a
day for as long as the instance ran (#6656).

| Variable | Default | Meaning |
|---|---|---|
| `HEALTH_LOG_RETENTION_DAYS` | `30` | Delete health log rows whose `checked_at` is older than this many days. Zero or negative keeps every row (the job does not run); a value that is not a number keeps the default; a value above 365000 is lowered to it. |

The pass runs hourly on one replica at a time (scheduler lease
`health_log_retention`, renewed while the pass runs) and deletes in batches of
5000 rows, oldest first, one short statement each, through the index on
`checked_at`, so a large backlog is worked off without a long transaction or
table lock. A pass stops after 100 batches (500,000 rows); the rest of a large
backlog goes in later passes, an hour apart. A pass that deletes anything logs one `Health log retention pass`
line with the rows it removed.

What the period costs: the health history views and the alert pipeline only
read recent rows, so any period of a day or more leaves them unchanged. Keep a
longer period only if you read the table directly for longer-term uptime
reporting.

On upgrade, rows older than 30 days are deleted by the first passes. Set
`HEALTH_LOG_RETENTION_DAYS=0` before upgrading to keep them.
