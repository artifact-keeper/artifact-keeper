---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **Opening an upload session answers the same for an unknown and for a hidden repository** (#7524, GHSA-p67j-r7h8-7fjr). `POST /api/v1/uploads` worded the two 404 responses differently. Both now have the body `{"code":"NOT_FOUND","message":"Repository not found"}`. Upgrade note: a client that read the `error` field, or the repository key in it, for an unknown repository must read `message` instead.
