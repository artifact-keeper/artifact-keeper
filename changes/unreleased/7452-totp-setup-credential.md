---
section: Security
issues: [#7452]
risk: behavior-change
migration: none
affects: [api, tokens]
action_required: false
---
- **TOTP setup, enable and disable accept only an interactive sign-in session, and setup no longer replaces an enabled authenticator** (#7452, GHSA-6fww-xrgr-9gpp). `POST /api/v1/auth/totp/setup` and `/enable` accepted any credential for the account, including an API token, and `/setup` replaced the stored secret even when two-factor authentication was already on. All three routes now accept only a token from a sign-in (password login, TOTP verification or SSO, or a refresh of one) and answer 403 to API tokens, service accounts, Basic credentials and tokens obtained from a registry or CI exchange (Conan, `docker login`, CI OIDC). `/setup` and `/enable` answer 409 when TOTP is already enabled; to move to a new authenticator, disable TOTP first (password and a current code), then set it up again. Enrolling from the web UI is unchanged, except that a browser session started before the upgrade must sign in again before it can change two-factor settings.
