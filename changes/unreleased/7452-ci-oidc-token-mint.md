---
section: Security
issues: [#7452]
risk: low
migration: none
affects: [tokens]
action_required: false
---
- **A CI OIDC credential can no longer mint an API token through `POST /api/v1/users/me/tokens` or `POST /api/v1/users/{id}/tokens`** (#7452, GHSA-rcx4-wrm2-5m2r). A credential from the CI OIDC exchange (`/api/v1/auth/ci/token`) is meant to live no longer than the CI job's token. The other self-service mint routes (`/api/v1/profile/access-tokens`, `/api/v1/auth/tokens` and the repository-token route) already refused it, but these two did not. They returned an API token for the CI service account that, under the default token policy, never expires, so one CI credential could be turned into a permanent one. Both routes now answer 403, like the others. An administrator can still issue a token for a CI account. This change does not revoke a token already minted this way. An administrator can list them with:

  ```sql
  SELECT t.id, t.name, t.created_at, u.username FROM api_tokens t
  JOIN users u ON u.id = t.user_id
  WHERE u.auth_provider = 'ci' AND t.revoked_at IS NULL;
  ```

  Review and revoke any it returns. Tokens an administrator issued on purpose appear there too.
