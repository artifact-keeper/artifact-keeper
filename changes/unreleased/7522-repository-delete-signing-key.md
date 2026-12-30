---
section: Fixed
issues: [#7522]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **Deleting a repository whose signing key another repository uses answers 409 instead of a delete job that fails** (#7522). A repository's signing keys go with it, but another repository's signing config can use one of them, and the delete job then failed on that binding after deleting the artifacts, leaving the repository renamed. `DELETE /api/v1/repositories/{key}` now refuses up front and leaves the repository untouched, naming the repositories to unbind for a signing administrator. Unbind with `"signing_key_id": null` (#7521), then delete again. A repository a failed job left behind is deleted the same way.
