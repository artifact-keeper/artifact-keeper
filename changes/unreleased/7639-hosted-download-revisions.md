---
section: Security
issues: [#7639]
risk: behavior-change
migration: online
affects: [database, api, scanning]
action_required: false
---
- **Hosted exposure reports match the downloaded digest to the scanned revision** (#7639). Buffered and streaming artifact-service reads and generic presigned redirects capture the selected SHA-256. Legacy and ID-only events are counted separately as unknown revisions, so confirmed downloader counts may decrease.
