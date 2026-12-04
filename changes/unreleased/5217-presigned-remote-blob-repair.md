---
section: Fixed
issues: [#5217]
---
- **A presigned redirect for a Remote OCI blob held as a stored copy now starts a background integrity check** (#5217). A redirect cannot verify bytes inline, so a bounded background check hashes the stored object about once per `OCI_PRESIGN_REPAIR_CHECK_INTERVAL_SECS` (default 24 hours) per blob per replica and repairs it from upstream on a mismatch. Until the repair succeeds, that replica serves the blob through the verified stream instead of redirecting. Blobs that live only in the pull-through proxy cache are not covered yet, and hosted repositories are not checked.
