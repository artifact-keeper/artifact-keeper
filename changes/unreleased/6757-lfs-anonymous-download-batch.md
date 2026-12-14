---
section: Fixed
issues: [#6757]
risk: behavior-change
migration: none
affects: [gitlfs]
action_required: false
---
- **`git lfs pull` and `git clone` work without credentials on a public Git LFS repository** (#6757). The download negotiation `POST /lfs/<key>/objects/batch` answered `401` to an anonymous caller, although the object `GET` it leads to was already open, so the client failed with "Git credentials not found". An anonymous download batch on a public repository now answers `200` with download actions that carry no credential, and a token restricted to other repositories gets the same answer there instead of `403`. The upload operation is unchanged: it still answers `401` without a credential and `403` without the repository `write` action or outside a token's repository restriction, and the object `PUT` and `verify` still answer `401` anonymously. Private and internal repositories still answer `401`. The batch request body is now capped at 1 MiB (it inherited the 2 GB object limit), which fits about ten thousand objects per request, git-lfs sends 100 by default. Contributed by @nicola-preda.
