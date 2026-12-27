---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [npm, virtual, scanning]
action_required: false
---
- **The older version an npm virtual repository serves in place of one its age gate withholds now goes through scan-on-proxy** (#7524, GHSA-2ppw-gc2w-fc35). When a Remote member's age gate withholds a version and the member or the virtual repository scans on proxy, the last-known-good tarball is served, held or refused by the same scan policy as any other tarball of that member. Repositories without scan-on-proxy are unchanged.
