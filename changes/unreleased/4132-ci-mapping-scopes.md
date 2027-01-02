---
section: Security
issues: [#4132]
risk: low
migration: online
affects: [oidc, tokens, database]
action_required: false
---
- **CI identity mappings can restrict token actions** (#4132). Set scopes after upgrading every replica. Omission preserves existing behavior. Kubernetes retains its fixed read-only ceiling. Existing credentials retain their claims until expiry.
