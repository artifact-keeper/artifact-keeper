---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [api, tokens]
action_required: true
---
- **Ending a user's sessions also covers a session that is being renewed or started at that moment** (#7524, GHSA-6xq2-hhr6-v5wg, GHSA-q435-hgxc-x6x3). Signing out or revoking a session now includes a refresh token whose renewal is in progress. When an account is deactivated or its password or second factor changes while a sign-in is in progress, the sign-in is refused and has to be repeated. A two-factor ticket issued before a password change, for a code or for enrollment, is refused before it changes anything on the account. Turning TOTP on is refused when the password changes while the request runs. Upgrade note, for a rolling upgrade with several replicas: until every replica runs this version, a sign-in or renewal on an old replica can still outlive a password reset or a session revocation, whichever replica handles it. Repeat every reset, deactivation or revocation made during the upgrade once all replicas are upgraded.
