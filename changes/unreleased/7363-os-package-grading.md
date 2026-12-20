---
section: Security
issues: [#7363]
---
- **Hosted Debian, RPM and Alpine packages are no longer recorded as scanned clean when nothing graded them** (#7363, GHSA-x3mh-8r9w-7f29). These packages were scanned with no distribution release, so the scan matched no advisories and read complete with zero findings, and scan policies, quality gates and promotion passed them. This line has no way to establish a distribution release, so such a scan now reads partial and `block_unscanned`, a promotion rule's `max_cve_severity` and a quality gate's `min_security_score` refuse the package, and a proxy rescan of a cached OS package leaves the stored verdict in place. Grading on a distribution release is available from 1.12.9 and 1.13.3. A migration marks existing zero-finding scans of these packages partial; see docs/security/scan-on-proxy.md for what this line covers.
