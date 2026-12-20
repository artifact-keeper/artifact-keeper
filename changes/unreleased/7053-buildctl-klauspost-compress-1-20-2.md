---
section: Security
issues: [#7053]
risk: none
migration: none
affects: []
action_required: false
---
- **The backend image's bundled `buildctl` now links klauspost/compress v1.20.2** (#7053). It fixes CVE-2026-116591 (denial of service via crafted zstd compressed input), which the Docker Publish scan reported against compress v1.19.2 in `buildctl`. BuildKit stays at v0.33.1. No v0.33.x release carries the fix, so the build overrides compress to v1.20.2, the version BuildKit's newer releases pin. Nothing else in `buildctl` changes.
