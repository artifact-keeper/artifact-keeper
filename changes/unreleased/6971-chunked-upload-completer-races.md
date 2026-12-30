---
section: Fixed
issues: [#6971]
risk: low
migration: none
affects: []
action_required: false
---
- **Chunked upload completion is fenced by the active completion lease** (#6971). Artifact/session commit now verifies the owning lease inside the commit transaction, stale completers no longer rewrite terminal session state or purge active staging, a refused chunk is deleted while its PATCH still holds the chunk lock, so it can no longer wipe the object a duplicate PATCH of the same chunk staged, and a post-commit metadata failure still answers 500 with the session marked failed.
