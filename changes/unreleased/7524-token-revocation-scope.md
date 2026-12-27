---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [tokens, api]
action_required: true
---
- **An API token can revoke only itself unless it may manage the account's tokens** (#7524, GHSA-448r-gfhx-96g2). The routes that revoke one of your own API tokens (`DELETE /api/v1/auth/tokens/{id}`, `/profile/access-tokens/{id}`, `/users/{id}/tokens/{id}` and `/users/me/tokens/{id}`) did not look at the scopes or repository restriction of the credential that asked. They now do. Password and SSO sessions are unchanged, and so is a token revoking itself. `DELETE /api/v1/repositories/{key}/tokens/{id}` is unchanged: revoking a token on a repository you manage is repository management, so an API token with the `write:repositories` scope can still revoke the tokens that the same user created for a repository it can reach.

  Upgrade note: a script that revokes other tokens with an API token now gets 403. So does `ak auth token revoke` after a plain `ak auth login` at a terminal, because that browser (device) sign-in gives a session with a scope list. Revoke from the web UI, or sign in with `ak auth login --password` or `--sso` first. A script can use a token with the `write:users`, `admin` or `*` scope and no repository restriction.
