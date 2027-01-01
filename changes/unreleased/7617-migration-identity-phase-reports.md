---
section: Fixed
issues: [#7617]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **Migration reports show the outcome of each identity phase** (#7617). Assessment reports distinguish a verified empty list from an unavailable or unassessed list. The server continues transferring repository content when explicitly asked to import users, groups or permissions, and reports `completed_with_errors` when the content finishes but the requested imports are unsupported. Omitted identity options default to off for new jobs.
