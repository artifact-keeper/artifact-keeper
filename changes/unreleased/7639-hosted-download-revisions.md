---
section: Added
issues: [#7639]
risk: low
migration: online
affects: [database, api]
action_required: false
---
- **Hosted download statistics can retain the selected SHA-256** (#7639). Buffered and streaming artifact-service reads and generic presigned redirects capture the revision before dispatch. Existing rows and ID-only events retain an unknown digest.
