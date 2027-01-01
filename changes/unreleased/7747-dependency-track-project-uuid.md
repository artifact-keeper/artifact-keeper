---
section: Security
issues: [#7747]
risk: low
migration: none
affects: [scanning, api]
action_required: false
---
- **Dependency-Track project routes accept only a UUID as the project id** (#7747). The findings, components, violations and current-metrics routes put the id from the request into the Dependency-Track URL unchecked, so an administrator could make the server send its API key to other paths of the same Dependency-Track host. They now answer `400` for an id that is not a UUID, as the metrics history route already did.
