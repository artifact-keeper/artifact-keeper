---
section: Security
issues: [#7452]
risk: low
migration: none
affects: [saml, sso]
action_required: false
---
- **SAML signature checking is stricter about which element a signature covers** (#7452, GHSA-xrrx-v8ph-qf6h). A crafted Response could be accepted with a signature that did not cover the assertion being used. Responses as common IdPs send them, signed at Response level, assertion level or both, are unaffected.
