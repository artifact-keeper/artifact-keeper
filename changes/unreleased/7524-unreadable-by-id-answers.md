---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **Artifacts and repositories a caller cannot read answer like missing ones on more routes** (#7524, GHSA-p67j-r7h8-7fjr). This covers artifact labels, package analysis, artifact and repository health, quality checks by id, the scan listings of one artifact and `POST /api/v1/sbom`. An MCP catalog approval request now also respects the repositories a token is limited to. Upgrade note: `GET /api/v1/security/artifacts/{id}/scans` and `GET /api/v1/security/scans?artifact_id=` answer an empty list instead of `404` for an artifact the caller cannot read, as they already did for an id that names no artifact. An empty list there means "no scans you may see", never "clean". A token limited to other repositories gets `403` when it requests an MCP approval on a public registry.
