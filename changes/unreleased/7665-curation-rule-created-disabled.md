---
section: Fixed
issues: [#7665]
risk: low
migration: none
affects: [api, web-ui]
action_required: false
---
- **A curation rule created with `enabled: false` is stored disabled** (#7665). The create request ignored the field, so a rule prepared with the "Enabled" switch off applied at once and could block packages. `POST /api/v1/curation/rules` now takes `enabled`, and a request without it still creates an enabled rule. Rules created before the upgrade are not changed, so check any that were meant to be off.
