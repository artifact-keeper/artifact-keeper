---
section: Fixed
issues: [#7248]
risk: low
migration: none
affects: [docker]
action_required: false
---
- **OCI v2 routes now reuse the shared auth service instead of constructing a fresh one per request** (#7248). Reusing `AppState.auth_service` restores API token cache hits and #6215 singleflight coalescing on `/v2/*`, avoiding repeated DB lookups and bcrypt verification for raw API-token credentials during parallel OCI pulls and chunked uploads. As on the other format routes, a raw API token revoked on another replica is refused as soon as the revocation notification arrives; a replica that has lost its notification connection can keep accepting a cached token until it reconnects, for at most 5 minutes.
