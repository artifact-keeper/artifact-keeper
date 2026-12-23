---
section: Security
issues: [#7452]
risk: low
migration: none
affects: [conan]
action_required: false
---
- **Conan `users/authenticate` no longer exchanges a download ticket for an access token** (#7452, GHSA-462q-22qv-6crj). A request authenticated only by a `?ticket=` download ticket received a regular access token for the ticket's owner, which outlived the ticket and could mint other credentials. Such a request is now answered with 401, as if no credential had been presented. Download tickets keep working for the downloads they are minted for, and Conan clients that log in with a username and password or an API token are unaffected.
