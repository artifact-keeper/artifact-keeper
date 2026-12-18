---
section: Fixed
issues: [#7140]
risk: low
migration: none
affects: [storage, quota]
action_required: false
---
- **Fixed usage-ledger quota admission follow-ups from #6996** (#7140). First-admission seeding for a repository with no ledger row now subtracts bytes already applied by a concurrent raw writer that created the ledger row during the no-row window, so admission does not double-count those bytes. Project-quota admission seeds missing sibling ledger rows through pending deltas under the admission advisory lock instead of taking a ledger row lock, avoiding the #6745 deadlock window on that path. Updated stale quota-admission comments to describe the advisory-lock admission shape.
