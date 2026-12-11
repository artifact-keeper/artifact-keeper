---
section: Security
issues: [#6992]
risk: behavior-change
migration: none
affects: [incus]
action_required: false
---
- **An Incus/LXC chunked upload can only be continued by the user who started it** (#6992). `PATCH` and `PUT /incus/{repo}/uploads/{id}` checked the token scope and the repository but not the session's owner, so another user with write access to the same repository who learned a session id could append to or complete that upload. Both now answer `404 Upload session not found` to anyone but the owner, as an unknown id does. `DELETE` already refused a non-owner with `403`; it now answers the same `404`. The upload-progress `GET` is unchanged and still answers for any live session id (#7025). A client that starts an upload as one user or service account and finishes it as another now gets `404`. Session ids are random and are returned only to the client that started the upload, so this is defence in depth, not a fix for a known exploit.
