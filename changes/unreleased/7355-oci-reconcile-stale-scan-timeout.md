---
section: Fixed
issues: [#7355]
risk: low
migration: none
affects: [docker]
action_required: false
---
- **Bounded OCI manifest reconcile stale-row scans with a per-page statement timeout** (#7355). A scan statement now examines at most 1000 rows and, like the removal of a stale row, runs under `OCI_MANIFESTS_RECONCILE_STATEMENT_TIMEOUT_SECS` (default 30 seconds, `0` disables). A range of rows that times out is retried in a smaller piece, then skipped and counted in `ak_oci_manifests_reconcile_failures_total`, so a slow range on a large catalog neither pins a connection and the reconcile lock nor keeps the stale rows after it from being removed.
