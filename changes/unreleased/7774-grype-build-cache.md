---
section: Fixed
issues: [#7774]
risk: behavior-change
migration: none
affects: [scanning]
action_required: false
---
- **Grype scanner version tokens track database file changes** (#7774). After a database import, a successful probe could leave the old build date in the token for up to an hour. The scanner now checks the file before reusing a cached date and retains the last known build when a probe fails.
