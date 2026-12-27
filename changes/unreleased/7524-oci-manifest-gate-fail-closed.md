---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [docker, quarantine]
action_required: false
---
- **An OCI manifest pull is refused when its quarantine state cannot be read** (#7524, GHSA-c6hx-4pc8-v967). When the database query behind the quarantine and scan-policy check of a manifest failed, the manifest was served. It now answers a retryable server error, as the other lookups of the same request do. A pull while the database is healthy is unchanged.
