---
section: Fixed
issues: [#7669]
risk: low
migration: none
affects: [sso, oidc, saml, ldap, api]
action_required: false
---
- **An account without a local password can turn off its two-factor authentication, and an administrator can reset it for another user** (#7669). `POST /api/v1/auth/totp/disable` always asked for a password, so an SSO account could enable TOTP but got `401 No password set` for every attempt to disable it. Such an account now needs a sign-in session and a current code, under the same rate limit, attempt budget and one-time use of a code as before. `password` may be left out of the request; an account that has a password still needs both. The new `POST /api/v1/users/{id}/totp/reset` is for a user who lost the authenticator and the backup codes: it removes the secret and the backup codes, ends the user's sessions and writes `TOTP_DISABLED` and `SESSIONS_INVALIDATED` audit entries that name the administrator. It accepts only an administrator's sign-in session, no API token, and not the administrator's own account.
