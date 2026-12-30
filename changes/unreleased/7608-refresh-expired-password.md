---
section: Security
issues: [#7608]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **A running session now ends when the password has expired** (#7608, GHSA-r535-3x9m-9m46). With `PASSWORD_EXPIRY_DAYS` set, an expired password was noticed only at the next password login, so a session that kept refreshing kept its access past the expiry date. `POST /api/v1/auth/refresh` now answers 401 for a local account whose password has expired. The session ends when its current access token expires, and signing in again asks for a new password. API tokens are unaffected and keep working, and so are SSO, LDAP and service accounts. Servers without password expiry (the default) see no change. Docker clients that stored a registry refresh token are not covered: that token keeps working until it expires.
