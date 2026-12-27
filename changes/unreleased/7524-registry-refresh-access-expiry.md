---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [docker, tokens]
action_required: false
---
- **An access token obtained with a registry refresh token no longer outlives that refresh token** (#7524, GHSA-vjh7-jmh2-45xr). When a Docker or OCI client exchanges its refresh token at `/v2/token`, the access token it receives now expires no later than the refresh token does, and `expires_in` reports the shorter lifetime. A refresh token that is not close to its own expiry still yields the configured access-token lifetime.
