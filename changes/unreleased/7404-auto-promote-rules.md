---
section: Fixed
issues: [#7404]
risk: behavior-change
migration: none
affects: [all]
action_required: false
---
- **Enabled `auto_promote` promotion rules now actually promote eligible artifacts during periodic sweeps** (#7404). `auto_promote` was stored and returned by the API but never evaluated or executed; a background worker now sweeps those rules and drives candidates through the manual promotion handler so quality gates, promotion policies, approvals, holds, audit records and rule criteria all apply identically.
