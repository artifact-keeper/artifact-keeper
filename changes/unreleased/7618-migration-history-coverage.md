---
section: Added
issues: [#7618]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **Migration and Blast Radius reports show gaps in pre-cutover history** (#7618). JSON migration reports identify unimported download events and security decisions, with the Nexus timestamp option reported separately. Blast Radius distinguishes the first retained hosted download record in the selected window from the unknown start of reliable coverage. No historical events or exceptions are imported.
