---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **A repository's quality gates are only readable by callers who may read the repository** (#7524, GHSA-8m55-c67q-8337). `GET /api/v1/quality/gates` leaves out the gates of repositories the caller cannot read, and `GET /api/v1/quality/gates/{id}` answers `404` for them, as for a gate that does not exist. Gates without a repository stay visible to every signed-in caller. Administrators still see all of them.
