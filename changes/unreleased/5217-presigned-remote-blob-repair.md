---
section: Fixed
issues: [#5217]
---
- **Remote OCI blobs served by a presigned redirect now get their corrupt stored copy repaired in the background** (#5217). The redirect cannot verify bytes inline; a bounded background integrity check now hashes a Remote blob at most once per configured interval, skips recent blobs in-process, and refetches from upstream on mismatch so the client's retry succeeds. Hosted repositories are not checked.
