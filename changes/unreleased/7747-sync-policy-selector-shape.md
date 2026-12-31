---
section: Fixed
issues: [#7747]
risk: behavior-change
migration: none
affects: [replication, api]
action_required: false
---
- **A sync policy with a selector or artifact filter of the wrong shape is refused with `400`** (#7747). Creating, updating or previewing a policy silently replaced a `repo_selector`, `peer_selector` or `artifact_filter` that could not be read with the default. A filter like `{"include_paths": "release/*"}` (text instead of a list) was therefore stored as no filter, and every artifact of the matched repositories was synced. The error now names the field and the problem. Stored policies are not affected and keep working. A field name that the server does not know is still ignored.
