---
section: Security
issues: [#7747]
risk: low
migration: none
affects: [scanning]
action_required: false
---
- **Every file is sent whole to the scanner adapter** (#7747). This corrects scan results that could be incomplete. The scanner adapter 1.7.7 has a matching fix and refuses an upload with an entry type it cannot store.

  Upgrade: scan artifacts again that were scanned through the scanner adapter (`TRIVY_ADAPTER_URL`) before this release.
