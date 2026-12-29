---
section: Fixed
issues: [#6791]
---
- **OCI blob range requests now read only the requested window from storage** (#6791). Single-byte-range GETs for stored OCI blobs use the backend's native ranged read instead of streaming from byte zero and skipping to the offset, so deep ranges in large layers no longer stall on object storage. The first piece is read before the `206` is sent, so a Remote whose stored object is gone still fetches it from upstream and an unreachable store still answers `503`; a range of a hosted Conda package gets the same check.
