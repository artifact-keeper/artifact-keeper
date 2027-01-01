---
section: Fixed
issues: [#7679]
risk: low
migration: none
affects: [scanning, remote, api]
action_required: false
---
- **Generated SBOMs identify the artifact they describe** (#7679). CycloneDX metadata and the package described by SPDX now include the artifact name, available version, package URL and SHA-256 digest. The SPDX document name includes the version when known. An unscanned artifact retains its incomplete inventory marker.
