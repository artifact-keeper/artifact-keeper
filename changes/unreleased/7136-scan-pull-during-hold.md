---
section: Fixed
issues: [#7136]
affects: [docker, scanning, quarantine]
---
- **An image under the upload hold can be read by the scan that decides about it** (#7136). The quarantine gate refused the scanner's own pull, so the Trivy adapter could not scan a held image. Only the short-lived scan token for exactly that repository is exempt.
