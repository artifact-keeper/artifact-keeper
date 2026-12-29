---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [api, tokens]
action_required: false
---
- **An open event stream follows the credential that opened it** (#7524, GHSA-v8qm-gcx3-v24j). `GET /api/v1/events/stream` validated the credential once, when the stream opened. It is now validated again every 30 seconds with the rules of a new request, and the stream ends when the credential was revoked, expired or signed out, or its owner was deactivated or must change the password. The administrator flag and the token's scopes are read again at the same time.

  Upgrade note: a stream now ends when its access token expires, so a client has to reconnect with a current credential, as the web UI does. A stream opened with a single-use `?ticket=` lasts at most 30 seconds.
