---
section: Fixed
issues: [#7653]
risk: low
migration: none
affects: [web-ui, api, storage]
action_required: false
---
- **Files uploaded in chunks are recorded as revisions in a versioned repository** (#7653). The chunked upload API, which the web UI uses for files of 100 MB or more, replaced the live file without recording a revision, so the replaced content could no longer be downloaded and the Versions tab marked an older file as latest. The revision is now written together with the file. A live file that no revision records, left by an earlier chunked upload, is recorded when the next upload with different content replaces it. Content that was already replaced without a revision cannot be brought back. Storage garbage collection now also keeps the content of a revision after the live file is deleted; before, it could remove it. That storage is therefore no longer freed by deleting the file, only by deleting the repository.
