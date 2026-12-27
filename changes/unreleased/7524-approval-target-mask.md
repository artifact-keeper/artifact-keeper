---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **Promotion approvals no longer name a target repository the caller cannot read** (#7524, GHSA-fx6j-m7q3-j24g). `GET /api/v1/approval/{id}`, `/pending` and `/history` return an empty `target_repository` and no `policy_result` in that case, like the promotion history does for the key. Callers who can read both repositories, and administrators, see the same as before.
