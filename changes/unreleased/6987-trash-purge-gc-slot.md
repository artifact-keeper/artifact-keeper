---
section: Fixed
issues: [#6987, #6968]
---
- **Purging an artifact from the trash no longer deletes bytes that a newly uploaded artifact still needs** (#6987, #6968). The purge used to check for other references to the stored object and delete it inside its own transaction, without the lease storage GC takes, so the same bytes uploaded at another path in that window ended up as a live artifact with no content behind it. The purge now goes the way GC does: it leases the object's GC slot before checking for references, deletes only the database rows in its transaction, and after the commit re-checks for a reference, deletes the object (and its row-less Maven checksum sidecars) and drops the slot. A purge whose transaction rolls back no longer leaves rows pointing at deleted bytes, and a failed object delete stays journaled for GC to retry instead of failing the purge. Dropping a GC journal row is now also limited to the writer that holds its lease.
