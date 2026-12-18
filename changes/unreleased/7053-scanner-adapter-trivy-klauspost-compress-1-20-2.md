---
section: Security
issues: [#7053]
risk: none
migration: none
affects: [scanning]
action_required: false
---
- **The scanner adapter's bundled trivy now links klauspost/compress v1.20.2** (#7053). It fixes CVE-2026-116591 (denial of service via crafted zstd compressed input), which the Docker Publish scan reported against compress v1.20.1 in the trivy binary shipped in the scanner-adapter image. The adapter image now builds trivy 0.76.0 from upstream source itself, with the same dependency overrides as the previous `artifact-keeper/trivy` 0.76.0-r6 build plus compress v1.20.2, so it still pairs with the 0.76.0 trivy server sidecar. The scanner adapter image version moves to 1.7.4.
