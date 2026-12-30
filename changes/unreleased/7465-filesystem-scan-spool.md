---
section: Fixed
issues: [#7465]
---
- **Trivy filesystem and Incus scans stream workspace archives to the scanner-adapter** (#7465). The backend keeps a private temporary tar under `SCAN_WORKSPACE_PATH` through polling and retries. Allow room for one additional uncompressed archive per concurrent adapter scan, including tar headers and padding. Use a disk-backed workspace to reduce memory pressure.
