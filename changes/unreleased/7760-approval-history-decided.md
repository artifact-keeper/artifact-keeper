---
section: Fixed
issues: [#7760]
risk: behavior-change
migration: none
affects: [api, web-ui]
action_required: false
---
- **The approval history lists decided requests only** (#7760, artifact-keeper-web#1508). Without a `status`, `GET /api/v1/approval/history` also returned the requests that are still pending, so with many open requests the approved and rejected ones moved to later pages of the History tab. Without a `status` it now returns approved and rejected requests, in the items and in the total. `status=pending` still lists the pending ones, as `GET /api/v1/approval/pending` does. A client that used the history without a `status` as a list of all requests must read the pending ones separately.
