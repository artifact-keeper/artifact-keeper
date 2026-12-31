---
section: Changed
issues: [#6430]
risk: behavior-change
migration: one-way
affects: [database, storage]
action_required: true
---
- Proxy catalog fills now follow database commit durability (#6430). Remove the obsolete catalog commit override. After upgrading all replicas, run `SELECT ak_set_proxy_usage_deltas(true)` as the table owner to enable insert-only accounting. Run it with `false` before rollback. See docs/security/proxy-cache-commit-after-gate.md.
