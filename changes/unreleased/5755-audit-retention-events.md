---
section: Security
issues: [#5755]
risk: low
migration: none
affects: [database, api]
action_required: false
---
- **Audit-log retention records each committed deletion batch** (#5755). The event includes the retention period, row count and administrator or scheduler identity. A failure to store the event rolls back that batch.
