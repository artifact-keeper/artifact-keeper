---
section: Fixed
issues: [#6634]
---
- **A filesystem scan refused because the Trivy scanner adapter is not ready now counts in `ak_scanner_health_check_failures_total`** (#6634). Only image scans recorded a failed `/probe/ready` attempt. A proxy download whose filesystem scan found the adapter down or still starting was refused under `fail_closed` without any metric moving, so an autoscaler waking the adapter from zero never saw it and the next pull failed the same way. Every failed readiness attempt on the filesystem path now counts with `scanner="trivy"` and the same `reason` values as the image path (`unreachable` or `unhealthy`).
