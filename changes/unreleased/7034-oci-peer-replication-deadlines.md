---
section: Fixed
issues: [#7034]
---
- **Slow OCI peer transfers can finish while they make progress** (#7034). Blob and manifest replication PUTs use the upload progress guard, and the sender refreshes its task claim during long transfers and aborts stalled requests.
