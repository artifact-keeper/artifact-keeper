---
section: Fixed
issues: [#7466]
---
- **OpenSCAP reports the workspace hard-link limit when unpacking an OCI image fails with `EMLINK`** (#7466). The scan still fails on an incomplete root filesystem. Use a filesystem with a higher per-file link limit for `SCAN_WORKSPACE_PATH` and mount it at the same path in the backend and OpenSCAP.
