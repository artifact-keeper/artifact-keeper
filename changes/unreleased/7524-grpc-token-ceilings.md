---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api, tokens]
action_required: true
---
- **The gRPC API applies a token's scopes and repository restriction when it decides who is an administrator, as the REST API does** (#7524, GHSA-g3gp-v4g9-6c3q). Every gRPC method is for administrators only. A token now passes only if its owner is an administrator, it grants `admin` or `*`, and it is not restricted to some repositories; any other token gets `PERMISSION_DENIED`. Administrator sessions and unrestricted `admin` tokens keep their access.

  Upgrade: a script that calls gRPC with a narrower token, or with a token from the device login, must switch to the access token of an administrator's login, or to a JWT exchanged from an unrestricted `admin` token. As before, gRPC does not accept a raw API token. The REST API still serves SBOM and CVE reads to a narrower token that can read the repository, but it also requires an administrator to write license policies or change a CVE status.
