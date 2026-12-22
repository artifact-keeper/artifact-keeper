---
section: Fixed
issues: [#7258]
affects: [docker]
---
- **Grype stages image layers in the scan workspace instead of `/tmp`** (#7258). The in-backend grype scan of a Docker/OCI image unpacks its layers under `TMPDIR`, which was the process default `/tmp`; the chart sizes the backend's `/tmp` emptyDir at 256Mi, so scanning one medium-sized image could get the backend pod evicted with every request in flight. Each grype run now gets a private `TMPDIR` under `<SCAN_WORKSPACE_PATH>/grype-tmp`, removed when the run ends (also after a run is killed at its timeout). If that directory cannot be created, grype keeps the inherited `TMPDIR` as before.
