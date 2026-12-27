---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [docker]
action_required: false
---
- **OCI blob uploads and failed flag lookups respect `promotion_only`** (#7524, GHSA-qchq-8492-m8vr). On a repository flagged `promotion_only`, opening a blob upload, a single-request blob upload and a blob mount now answer `409 DENIED`, as finishing an upload and pushing a manifest already did, so a blocked `docker push` stops at its first new layer. When the flag cannot be read because the database query fails, blob completion, manifest push and manifest delete answer a server error instead of going ahead. An upload that was already open when the flag was set takes no further chunks; it can still be cancelled. Promotion into such a repository is unchanged.
