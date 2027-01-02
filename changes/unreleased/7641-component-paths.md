---
section: Added
issues: [#7641]
risk: low
migration: online
affects: [scanning, npm]
action_required: false
---
- **Find how a component enters hosted artifacts** (#7641). Search by exact name and version through `GET /api/v1/sbom/component-paths`. Repository administrators can submit digest-bound CycloneDX or npm lockfile evidence to explain direct dependencies, nested packages and image layers. Stored SBOMs with an identified subject report matches only for the current digest. Older inventories without a subject report document membership with a null digest. The response flags partial inventories, missing edges, cycles and traversal limits.
