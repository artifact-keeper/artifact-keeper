---
section: Fixed
issues: [#6772, #6606]
---
- **Deleting a Cargo crate version or a Maven version now clears the cached index and metadata on every replica, not only the one that handled it** (#6772, #6606). The Cargo sparse-index cache and the Maven `maven-metadata.xml` generation and Virtual merge caches live in each backend process. A REST delete cleared them on the replica that served it, and a lifecycle sweep on the replica holding the scheduler lease. The other replicas kept listing the removed version for up to 300 seconds (Cargo) or 60 seconds (Maven). A Maven delete also never dropped the Virtual merges, even locally. Both invalidations, and a Cargo publish's, are now sent to the other replicas over Postgres `NOTIFY`, as npm packument invalidations already are, on a new channel `ak_format_index_invalidation_v1` that older replicas ignore during a rolling upgrade. A replica that misses a notification still converges within the cache TTL.
