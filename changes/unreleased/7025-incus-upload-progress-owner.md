---
section: Security
issues: [#7025]
risk: behavior-change
migration: none
affects: [incus]
action_required: false
---
- **Incus/LXC upload progress is visible only to the user who started the upload** (#7025). `GET /incus/{repo}/uploads/{id}` had no authentication or owner check of its own, so on a public repository anyone holding a session id could read that upload's path, byte count, status, finalize error and artifact id. It now requires credentials with the `write:artifacts` scope, as `PATCH` and `PUT` do, answers `401` without them, and answers `404 Upload session not found` to anyone but the owner. The `ak` CLI and the test suite already poll with the uploader's credentials. A client that polls anonymously, or as a different user from the one that uploaded, now gets `401` or `404`.
