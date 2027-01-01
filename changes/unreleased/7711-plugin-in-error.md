---
section: Fixed
issues: [#7711]
risk: low
migration: none
affects: [api]
action_required: false
---
- **A plugin in status `error` can be disabled and enabled again** (#7711). Both calls answered 200 and changed nothing when a version before 1.13.0 had left the plugin in `error`. Enabling also clears the stored error message. A plugin whose module no replica has stored is still not loaded after that; reinstall it.
