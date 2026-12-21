---
section: Fixed
issues: [#6971]
risk: low
migration: none
affects: []
action_required: false
---
- **Chunked upload completion is fenced by the active completion lease** (#6971). Artifact/session commit now verifies the owning lease inside the commit transaction, stale completers no longer rewrite terminal session state or purge active staging, and refused duplicate chunk writes no longer delete staged bytes needed by a concurrent completer.
