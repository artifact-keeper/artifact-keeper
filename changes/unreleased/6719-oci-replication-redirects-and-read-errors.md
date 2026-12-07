---
section: Fixed
issues: [#6719, #6637]
---
- **OCI peer replication names a redirecting peer and a storage read that fails mid-layer** (#6719, #6637). Since OCI blobs and manifests are streamed to the peer (#6637), the request body cannot be replayed, so the sync worker no longer follows a 307 or 308 from the peer's endpoint. Such a push now fails with `Peer endpoint redirects (HTTP <status>, Location: <url>); configure the peer's final URL` instead of a bare `Remote peer returned 307`. Register the peer with the URL it finally serves on. A storage read that fails part-way through a layer is reported as `Storage read error for <digest>` even when the peer answers an error status first. On the receiving side, a failure to store a replicated blob answers the same sanitised storage message as the other storage errors on that route, not the backend's raw error text.
