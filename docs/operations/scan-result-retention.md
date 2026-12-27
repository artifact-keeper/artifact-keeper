# Scan result retention

Every scan writes one `scan_results` row and its `scan_findings` rows, and a
dedup reuse of an earlier scan copies that scan's findings. Until this change
nothing ever deleted either, so on an install that scans every CI push most of
`scan_findings` belonged to scans a newer scan of the same artifact had
already replaced (#7233).

| Variable | Default | Meaning |
|---|---|---|
| `SCAN_RESULT_RETENTION_DAYS` | unset (off) | Delete a superseded scan result, with its findings and package inventory, once it is older than this many days. Unset, zero, negative or not a number keeps every scan result (the job does not run); a value above 365000 is lowered to it. |

On this patch release line the job is opt-in. From 1.14 it runs by default with a 365-day period.

A scan result is superseded when a newer complete scan of the same artifact
and scan type exists and the result is outside both sets the server reads as
"the current scans": the download gate's window (the latest complete scan and
every scan created after it) and the latest completed scan the security
counts use. When the result is a scan of the bytes the artifact holds now,
the newer scan must be of the same bytes too: after other bytes were stored
and the first ones written back, their own scan is still the current one. Queued and running scans and `external` submissions are never
deleted. A dedup copy of a deleted scan keeps its own findings, and a
`cve_history` entry that names it keeps its content; both lose only the link
to it.

The pass runs hourly on one replica at a time (scheduler lease
`scan_result_retention`, renewed while the pass runs). It deletes 200 scan
results per statement, oldest first, each statement short, and stops after 50
batches (10,000 scan results); the rest of a backlog goes in later passes, an
hour apart. A pass that deletes anything logs one `Scan result retention pass`
line with the count.

What the period costs: repository scores, the security dashboards, the
download gate and policy evaluation read only the current scans and do not
change. The scan history of an artifact and its CVE timeline
(`first_detected_at`, and CVEs a later scan no longer reports, shown as fixed)
are built from every scan on record, so detections found only in scans older
than the period drop out of them.

Once a period is set, the first passes delete the superseded scan results
older than it. Disk space comes back to PostgreSQL for reuse through autovacuum; the
table files shrink only after a `VACUUM FULL` or `pg_repack`.

Migrations 484 and 485 add indexes on `scan_results.source_scan_id` and
`cve_history.scan_result_id`, built `CONCURRENTLY`. They back the
`ON DELETE SET NULL` foreign keys, so deleting a scan no longer scans either
table.
