---
section: Security
issues: [#0000]
risk: low
migration: online
affects: [tokens, sso, ldap, saml, oidc, database]
action_required: false
---
- **Demoting an administrator now takes effect at once for their API tokens on every replica** (#0000, GHSA-59pj-c674-835f). A demotion, or an admin change from SSO or LDAP role sync, could leave the user's API tokens with administrator access for up to five minutes on other replicas (on every replica for the role sync); the change is now sent to every replica and applied before the tokens are trusted again.
