---
section: Security
issues: [#0000]
risk: low
migration: none
affects: [replication, quarantine, scanning]
action_required: false
---
- **Replication no longer sends artifacts that this instance holds in quarantine or has rejected** (#0000, GHSA-rphp-f8hv-jhq3). Such artifacts were pushed to peer instances, which could then serve them; their pushes now wait until the artifact is released, and copies delivered before the upgrade are not removed from peers.
