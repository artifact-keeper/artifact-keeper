---
section: Fixed
issues: [#6657]
---
- **Abandoned SSO logins no longer leave their login state behind for good** (#6657). Starting an OIDC or SAML login stores a `sso_sessions` row that only a completed callback removed, so every login that was started and never finished stayed in the table. A scheduled pass now deletes expired sessions every `SSO_SESSION_CLEANUP_INTERVAL_SECS` (default 600 seconds; `0` turns it off), on one replica, in batches of 5000 rows. See `docs/operations/sso-session-cleanup.md`.
