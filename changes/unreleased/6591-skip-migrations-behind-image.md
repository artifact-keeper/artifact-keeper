---
section: Changed
issues: [#6591, #6194]
risk: behavior-change
migration: none
affects: [database, helm-chart]
action_required: false
---
- **`SKIP_MIGRATIONS=true` no longer starts a backend on a database that lacks migrations its image embeds** (#6591, #6194). With the flag the server applied nothing and checked nothing, so a pod whose pre-upgrade `db-migrate` Job failed or never ran started and served on the older schema. It now compares the embedded migrations with `_sqlx_migrations` after the ledger repairs and refuses to start when one is missing or recorded as failed, naming the versions and pointing at `artifact-keeper db-migrate`. A ledger ahead of the image, the rollback case, still starts, and a checksum that differs from the binary's is logged, not refused, because the ledger repairs rewrite checksums of migrations edited after release. A fresh database started with the flag now refuses instead of failing later on missing tables. A pod that starts while the migration Job is still running exits and starts on a later restart. Nothing to change for a deployment whose migrations run before its pods start. Contributed by @nicola-preda.
