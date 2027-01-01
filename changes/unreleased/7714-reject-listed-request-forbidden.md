---
section: Fixed
issues: [#7714]
risk: low
migration: none
affects: [api, web-ui]
action_required: false
---
- **Rejecting a listed promotion request without a role on its repositories answers 403 instead of "Approval request not found"** (#7714). An administrator sees every request in the approval queue, but rejecting one answered 404 when they held no role on the source or target repository. `POST /api/v1/approval/{id}/reject` now gives the same 403 as approve and names the repository. Who may reject is unchanged, and a caller who cannot read the repositories still gets the 404.
