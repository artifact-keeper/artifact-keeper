---
section: Fixed
issues: [#7281]
risk: low
migration: none
affects: [pub, remote, scanning]
action_required: false
---
- **Pub packages with long file paths are no longer refused by scan-on-proxy** (#7281). Packages with a path of 100 bytes or more, which includes many Flutter plugins, were answered with `423 scan_identity_unestablished` when the Remote scans with `fail_closed`. The scan now reads those paths in full, as the pub client does.
