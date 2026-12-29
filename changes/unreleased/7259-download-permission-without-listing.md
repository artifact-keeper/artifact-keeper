---
section: Added
issues: [#7259]
risk: low
migration: none
affects: [api, tokens]
action_required: false
---
- **Added a `download` permission action that grants artifact downloads without repository discovery** (#7259). Repositories granted only `download` can be fetched through format and download routes when token scopes allow artifact reads, but they no longer appear in repository listings, search, package catalogs, dashboard counts, or `GET /api/v1/repositories/{key}` responses for that principal.
