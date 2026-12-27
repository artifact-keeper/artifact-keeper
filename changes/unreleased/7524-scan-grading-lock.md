---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [scanning, quarantine]
action_required: false
---
- **Overlapping scans of one artifact can no longer release a hold that the newest scan refuses** (#7524, GHSA-mqh5-628r-f48r). When two scans of the same artifact overlapped with different results, for example an upload scan and a rescan after a vulnerability database update, one scan could release the artifact's scan-policy hold, or mark it clean, after the other had recorded a failing verdict. Promotion's hold check, the download-holds list and the web UI then treated a vulnerable artifact as released. A scan's quarantine decision, the failed-scan path and the release that follows a finding acknowledgement are now each made under a lock on the artifact, so each decision reads the newest verdict and no other decision lands in between. Uploads and administrator actions on an artifact wait for a decision in progress to finish.
