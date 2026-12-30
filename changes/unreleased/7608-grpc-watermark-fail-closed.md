---
section: Security
issues: [#7608]
risk: low
migration: none
affects: [api]
action_required: false
---
- **gRPC no longer accepts a revoked access token when its revocation check cannot be read** (#7608, GHSA-jhj6-4g9j-35h4). The gRPC API treated a failed database read of the credential-change check as "not revoked", so an access token issued before a password change, a password reset or a two-factor change could be accepted again while that read failed. The call is now refused with `UNAVAILABLE` and can be retried; the REST API already refused it.
