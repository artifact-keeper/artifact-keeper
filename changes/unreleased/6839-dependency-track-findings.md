---
section: Fixed
issues: [#6839]
risk: low
migration: none
affects: [scanning]
action_required: false
---
- **Dependency-Track project findings load for large projects** (#6839). Artifact Keeper stops after one request when Dependency-Track has already returned the full findings collection.
