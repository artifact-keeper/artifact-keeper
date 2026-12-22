---
section: Security
issues: [#7365]
risk: behavior-change
migration: none
affects: [api, tokens, oidc]
action_required: false
---
- **Repository-scoped credentials can no longer manage groups** (#7365, GHSA-xv72-69q2-vg45). An API token or CI OIDC session restricted to some repositories could still create, rename and delete groups and change group membership through its owner's group or system administration rights, reaching beyond the repositories it was limited to; group management now requires an unrestricted credential, as project administration already did.
