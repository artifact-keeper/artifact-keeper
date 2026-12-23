---
section: Fixed
issues: [#6791]
---
- **OCI blob range requests now read only the requested window from storage** (#6791). Single-byte-range GETs for stored OCI blobs use the backend's native ranged read instead of streaming from byte zero and skipping to the offset, so deep ranges in large layers no longer stall on object storage.
