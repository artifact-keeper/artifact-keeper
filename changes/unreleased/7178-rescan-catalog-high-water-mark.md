---
section: Security
issues: [#7178]
risk: low
migration: online
affects: [remote, scanning, database]
action_required: false
---
- **A partial rescan of a proxied package can no longer clear a vulnerable verdict** (#7178, GHSA-59r3-w7wc-7j42). Rescans that examined less of a package than an earlier scan could together replace a vulnerable verdict with clean; a clean rescan now has to cover at least as much of the package as any earlier scan of it. This release adds a database migration.
