---
section: Fixed
issues: [#6658]
---
- **Unredeemed SSO exchange codes are now deleted shortly after they expire** (#6658). A code was removed only when it was redeemed, so every abandoned SSO login left one behind. A scheduled pass now deletes expired codes every `SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS` (default 60 seconds), on one replica, in batches of 5000 rows. See `docs/operations/sso-exchange-code-cleanup.md`.
