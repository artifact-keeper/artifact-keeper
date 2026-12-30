---
section: Security
issues: [#7608]
risk: low
migration: none
affects: [scanning, docker, tokens]
action_required: false
---
- **The per-scan registry token is accepted only on the registry pull routes, and renewing it never extends its lifetime** (#7608, GHSA-6cjp-mm5w-47wx). The short-lived token the backend mints for its image scanner is pinned to the one repository being scanned, but only the OCI read handlers enforced that pin. Presented on `/api/v1` it was an ordinary session for the scanner service account, so it could read other repositories that account can see, and before 1.13.5 it could also mint a non-expiring API token for it. Presented as a Docker password it was exchanged for a registry token without the pin. Every endpoint except the OCI Bearer slot (`/v2/...` and `/v2/token`) now refuses it, gRPC included. In addition, exchanging a scan token on `/v2/token` used to return a new scan token with the full scan lifetime, so re-presenting each new token renewed access indefinitely. The new token now expires no later than the one presented. Image scanning is unchanged, also with guest access turned off, and so is the MCP registry's lookup of OCI packages: both pull with the token in the Bearer slot. This change does not revoke an API token that was already minted with a scan token. The scanner account (`_ak_scanner`) is not meant to hold any. An administrator can list them with:

  ```sql
  SELECT id, name, created_at FROM api_tokens
  WHERE user_id = (SELECT id FROM users WHERE username = '_ak_scanner')
    AND revoked_at IS NULL;
  ```

  Revoke any token it returns.
