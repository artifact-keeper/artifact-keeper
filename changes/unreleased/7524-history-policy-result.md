---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **The promotion history leaves out the policy result for a target repository the caller cannot read** (#7524, GHSA-fx6j-m7q3-j24g). `GET /api/v1/promotion/repositories/{key}/promotion-history` already left out the key of such a repository. Callers who can read the target, and administrators, see the same as before.
