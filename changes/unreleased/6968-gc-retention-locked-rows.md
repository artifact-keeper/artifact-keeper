---
section: Fixed
issues: [#7291, #6968]
---
- **Storage GC no longer hard-deletes a trashed artifact that is still inside its trash retention window** (#7291, #6968). With `GC_TRASH_RETENTION_DAYS` set, the orphan-key sweep checked a key's trashed rows against the window, then deleted every trashed row of the key. An artifact of the same content uploaded and trashed between the two steps was deleted with them, so it could no longer be restored. The sweep now deletes only the rows it checked.
