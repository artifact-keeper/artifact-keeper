---
section: Security
issues: [#7524]
risk: behavior-change
migration: online
affects: [ldap, tokens, quarantine, api, database]
action_required: false
---
- **Project, LDAP, label and quarantine changes take effect at once** (#7524, GHSA-rhmf-cv59-4cxm). Taking a repository out of a project, or deleting the project, now ends the access inherited from it on every replica, not only on the one that handled the change. With `LDAP_BASIC_AUTH_PASSTHROUGH` on, a cached directory credential is no longer accepted after its provider is disabled or deleted, and is checked against the directory again after the provider is edited. An API token with a repository selector loses a repository as soon as the repository stops matching. A registry token already issued for such a token (`/v2/token`) keeps its repository list until it expires, 30 minutes by default (`JWT_ACCESS_TOKEN_EXPIRY_MINUTES`). A change of a repository's quarantine settings applies to uploads on every replica. Migration 504 adds three triggers.
