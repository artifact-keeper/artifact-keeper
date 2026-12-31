---
section: Changed
issues: [#6631]
risk: low
migration: none
affects: [api, database]
action_required: false
---
- **Generic hosted downloads reuse the gated artifact row** (#6631). Streaming and presigned responses use the selected storage key without a second path lookup. OCI manifest aliases still use the manifest gate. Hosted OCI blob reads check direct image links alongside the storage key and retain scan enforcement.
