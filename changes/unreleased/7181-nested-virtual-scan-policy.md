---
section: Security
issues: [#7181]
risk: low
migration: none
affects: [virtual, remote, scanning, docker]
action_required: false
---
- **Pulling through a virtual repository now applies the scan-on-proxy policy of every nested virtual on the way** (#7181, GHSA-cfmw-q8vq-q4gv). A policy set on an inner virtual was ignored when its remote members were pulled through an outer virtual; the strictest policy along the chain now applies.
