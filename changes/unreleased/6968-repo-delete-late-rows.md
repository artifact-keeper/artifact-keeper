---
section: Fixed
issues: [#7292, #6968]
---
- **A repository delete no longer leaks the stored object of an upload that landed during its last step** (#7292, #6968). The delete job removes a repository's rows in batches, recording each object for its purge, then deletes the repository row, which cascades whatever is left. An upload that committed after the last batch (a replica with a stale repository cache keeps accepting uploads under the old key for up to a minute) was cascaded with no record, so its object stayed in storage forever. The final step now locks the repository row, which waits for such an upload to commit, and records every remaining row and OCI object before the delete.
