---
section: Fixed
issues: [#7355]
risk: low
migration: none
affects: [docker]
action_required: false
---
- **Bounded OCI manifest reconcile stale-row scans with a per-page statement timeout** (#7355). Reconcile stale-page scans now run under `OCI_MANIFESTS_RECONCILE_STATEMENT_TIMEOUT_SECS` (default 30 seconds, `0` disables) and report timeouts as pass-local failures, so a pathological large-catalog page cannot pin a connection or the reconcile lock indefinitely.
