---
section: Security
issues: [#7381]
risk: none
migration: none
affects: [scanning]
action_required: false
---
- **The scanner adapter's bundled trivy now links golang.org/x/net v0.64.0** (#7381). It fixes CVE-2026-97044 (net/http denial of service), which the Docker Publish scan reported against x/net v0.62.0 in the trivy binary shipped in the scanner-adapter image. Trivy stays at 0.76.0, so it still pairs with the 0.76.0 trivy server sidecar; only its x/net override moves, with the golang.org/x modules that version requires. The scanner adapter image version moves to 1.7.6.
