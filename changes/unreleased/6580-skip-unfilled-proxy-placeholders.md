---
section: Fixed
issues: [#6580]
---
- **A proxy cache fill that does not commit no longer shows up as a cached object** (#6580). Every proxied serve records a placeholder catalog row (`size_bytes = 0`, no checksum) that the cache write replaces once the body is stored. When the write did not commit (a client gone before the end of the body, an upstream body cut short, a failed storage write), the placeholder stayed and named objects that were never written. The Remote's artifact listing and its count, the Maven component file lists, the Debian `dists/` walk and the storage statistics refresh (`blob_count`, the per-path tree's `file_count`) now skip placeholder rows. The rows themselves stay, because the download history of those serves links to them, so download counts are unchanged. Byte totals were never affected, a placeholder holds 0 bytes. `GET /api/v1/admin/stats` and the analytics snapshots still count every catalog row in `proxy_artifact_count`
