---
section: Security
issues: [#7381]
risk: none
migration: none
affects: []
action_required: false
---
- **The backend image's bundled `buildctl` and `grype` now link golang.org/x/net v0.64.0** (#7381). It fixes CVE-2026-97044 (net/http denial of service), which the Docker Publish scan reported against x/net v0.62.0 in both binaries. BuildKit stays at v0.33.1 and grype at v0.121.3: no release of either pins the fix yet, so the builds override x/net to v0.64.0, the Go team's fix release. The Alpine image's `grype` gets the same override. Nothing else in either tool changes beyond the golang.org/x modules x/net v0.64.0 requires.
