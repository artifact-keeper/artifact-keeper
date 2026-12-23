---
section: Security
issues: [#7452]
risk: low
migration: none
affects: [conan, docker]
action_required: false
---
- **A token issued in exchange for an API token now ends when that API token expires or is revoked** (#7452, GHSA-r977-7gg9-r3gc). Conan `users/authenticate` capped the token it issues at the presented credential's expiry (#3460) only when the credential arrived as `Authorization: Basic`, `Authorization: Bearer` or `X-API-Key`; presented as `Authorization: Token`, `Authorization: ApiKey`, a scheme-less `Authorization` value or the session cookie, it received the full access lifetime. The expiry is now taken from the credential the authentication middleware validated, whatever carried it. In addition, a token issued by Conan `users/authenticate` or Docker `/v2/token` in exchange for an API token, and any token exchanged from it in turn, is refused as soon as that API token is revoked, instead of staying valid until it expires. A token exchanged from a login session's token likewise ends when that session signs out. Signing out with an exchanged token ends that token alone: the API token or login session it was exchanged from stays valid, and can be exchanged again. Logging in with a username and password still receives the full access lifetime, and a request authenticated only by a download ticket no longer receives a token from Conan `users/authenticate`.
