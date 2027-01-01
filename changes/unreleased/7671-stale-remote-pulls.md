---
section: Fixed
issues: [#7671]
risk: low
migration: none
affects: [docker, remote]
action_required: false
---
- **The stale artifacts list counts pulls through a remote repository** (#7671). Pulls through a remote repository are recorded in the proxy download history, but the list read only the history of hosted downloads, so images pulled every day were listed as never downloaded. For remote repositories the count and the last download now include the proxy pulls of the same digest. Other repositories are unchanged.
