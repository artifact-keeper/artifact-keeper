---
section: Fixed
issues: [#6773, #6606]
---
- **A Cargo index invalidation for a repository inside many Virtuals now always reaches the other replicas** (#6773, #6606). The cross-replica message (#6772) carried the full list of repository and Virtual keys in every chunk, so a repository inside many Virtuals with long keys could produce a notification over the size limit, and the other replicas then missed the invalidation until their cache TTL. The key list is now split as well. A Maven delete also clears the local metadata caches once, after the stored documents are removed, instead of twice.
