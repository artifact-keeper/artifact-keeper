# Scan result retention

Every scan writes one `scan_results` row and its `scan_findings` rows, and a
dedup reuse of an earlier scan copies that scan's findings. Nothing ever
deleted either, so on an install that scans every CI push most of
`scan_findings` belonged to scans a newer scan of the same artifact had
already replaced (#7233).

| Variable | Default | Meaning |
|---|---|---|
| `SCAN_RESULT_RETENTION_DAYS` | unset (off) | Delete a superseded scan result, with its findings and package inventory, once it is older than this many days. Unset, zero, negative or not a number keeps every scan result (the job does not run); a value above 365000 is lowered to it. |

On 1.11.x the job is opt-in. This line's post-scan policy gate checks whether
an artifact has an unacknowledged finding in any scan on record, superseded
scans included. Deleting an old scan therefore lets an artifact through when
the only unacknowledged findings against it were in that scan, findings a
newer scan no longer reports. Later releases grade only the current scans;
1.14 runs the job by default with a 365-day period.

A scan result is superseded when a newer complete scan of the same artifact
and scan type exists, the result was created before it, and it ranks below it
in the order the security counts and the policy's per-scan-type check use
(completion time, then creation time). Queued and running scans, `external`
submissions, and any scan a dedup copy names as its source are never deleted.
A `cve_history` entry that names a deleted scan keeps its content and loses
only the link.

The pass runs hourly on one replica at a time (scheduler lease
`scan_result_retention`, renewed while the pass runs). It deletes 200 scan
results per statement, oldest first, each statement short, and stops after 50
batches (10,000 scan results); the rest of a backlog goes in later passes, an
hour apart. A pass that deletes anything logs one `Scan result retention pass`
line with the count.

What the period costs: repository scores and the security dashboards read
only the current scans and do not change. An artifact's scan history and CVE
timeline are built from every scan on record, so detections found only in
scans older than the period drop out of them. Disk space comes back to
PostgreSQL for reuse through autovacuum; the table files shrink only after a
`VACUUM FULL` or `pg_repack`.

Migrations 484 and 485 add indexes on `scan_results.source_scan_id` and
`cve_history.scan_result_id`, built `CONCURRENTLY`, so deleting a scan does
not scan either table.
