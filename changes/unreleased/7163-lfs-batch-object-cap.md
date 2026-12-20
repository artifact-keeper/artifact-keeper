---
section: Fixed
issues: [#7163, #6757]
risk: behavior-change
migration: none
affects: [gitlfs]
action_required: false
---
- **A Git LFS batch request names at most 1000 objects** (#7163, #6757). The batch resolves each object with its own database query, and since the anonymous download batch on public repositories opened (#6757) one unauthenticated request could name about ten thousand objects within the 1 MiB body cap. `POST /lfs/<key>/objects/batch` now answers `413` with the LFS error body above 1000 objects, for download and upload, anonymous and authenticated alike. git-lfs sends 100 objects per batch by default (`lfs.transfer.batchSize`), a client configured above 1000 gets the `413` the batch API allows for it. Contributed by @nicola-preda.
