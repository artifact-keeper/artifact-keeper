---
section: Security
issues: [#7024]
risk: behavior-change
migration: none
affects: [docker]
action_required: false
---
- **An OCI blob upload session can only be used by the user who started it** (#7024). `PATCH`, `GET`, `PUT` and `DELETE /v2/{name}/blobs/uploads/{uuid}` checked the token scope, write access to the repository and that the session belonged to that repository, but not who started it, so another user with push access to the same repository who learned a session id could append to, read, complete or cancel that upload. They now answer `404 BLOB_UPLOAD_UNKNOWN` to anyone but the owner, as an unknown id does, and a retried completion `PUT` is answered from a completion still running only for the owner. A client that starts an upload as one user or service account and continues it as another now gets `404`. Session ids are random and are returned only to the client that started the upload, so this is defence in depth, not a fix for a known exploit.
