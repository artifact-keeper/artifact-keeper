---
section: Security
issues: [#0000]
risk: behavior-change
migration: online
affects: [debian, rpm, alpine, generic, remote, scanning, api, database]
action_required: true
---
- **Hosted Debian, RPM and Alpine packages are no longer recorded as scanned clean when nothing graded them** (#0000, GHSA-x3mh-8r9w-7f29). These packages were scanned with no distribution release, so the scan matched no advisories and read complete with zero findings, scan policies, quality gates and promotion passed them, and a proxy rescan could replace a stored blocking verdict with such a clean; a package is now graded on the release its own metadata names or on a new per-repository distribution setting, a scan with no usable release reads partial and `block_unscanned` refuses it, and a proxy rescan grades on the stored release or leaves the stored verdict in place. A migration marks existing zero-finding scans of these packages partial; see docs/security/scan-on-proxy.md for the rollout.
