---
section: Security
issues: [#7452]
risk: breaking
migration: none
affects: [api, tokens, cli]
action_required: true
---
- **The remote-instance relay no longer accepts narrowed credentials (#7452, GHSA-5xp5-jrw2-8334).** `/api/v1/instances/{id}/proxy/...` sends the API key its owner stored for that remote instance, but it accepted any credential of the owner and checked neither the credential's scopes nor its repository restriction, so a `read:artifacts` or repository-restricted token could send `POST`, `PUT`, `PATCH` and `DELETE` requests to the remote with the stored key. Every route under `/api/v1/instances` (listing, registering and deleting remote instances, and the relay) now needs a password or SSO sign-in (the web UI's session, or basic auth), or a token whose scopes include `*` or `admin` with no repository restriction. Anything else gets `403` before the request body is read: a scoped API token, a JWT exchanged from one (for example through `docker login`), a download ticket, and a CLI login through device sign-in (`ak auth login` when the server has device authorization enabled), whose session is scoped and never carries `*` or `admin`, for admins too. Action: users of `ak admin instance` who sign in with the device flow should sign in with `ak auth login --password` or SSO instead, or use a `*` token. Only an admin can mint a `*` or `admin` token, so for a non-admin's automation the remaining options are basic auth with the user's password, or calling the remote instance directly with a credential of its own. The web UI is unaffected.
