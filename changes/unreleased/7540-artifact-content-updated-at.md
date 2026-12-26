---
section: Added
issues: [#7540]
risk: low
migration: online
affects: [api, database]
action_required: false
---
- **An artifact whose bytes were replaced in place no longer looks unchanged: `ArtifactResponse` carries `content_updated_at`** (#7540, artifact-keeper/artifact-keeper-web#1042). A delete followed by an upload of other bytes to the same path revives the same row, so the artifact kept its id, `created_at` and download history. Migration 511 adds a nullable `artifacts.content_updated_at`, set only when a write stores a different SHA-256 on an existing row: the upload upsert (single `PUT`, multipart and chunked uploads, peer replication), Maven deploys and plugin prefix metadata, OCI tag pushes and Remote manifest caching, Protobuf label indexes, MCP edits and migration imports. A delete, a trash restore, a rename, a quarantine change or a re-upload of the same bytes leaves it alone. The listing, `GET /api/v1/repositories/{key}/artifacts/{path}`, `GET /api/v1/artifacts/{id}` and the upload response always send it, `null` when the bytes were never replaced. Rows replaced before the upgrade stay `null`, and a replacement written by a replica still on the previous release during a rolling upgrade is not recorded.
