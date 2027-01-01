---
section: Fixed
issues: [#7679]
risk: behavior-change
migration: none
affects: [scanning, remote, api]
action_required: false
---
- **Generated SBOMs identify the artifact they describe** (#7679). CycloneDX metadata and the package described by SPDX now include the artifact name, available version, package URL and SHA-256 digest. The SPDX document name includes the version when known. Generation excludes scans of earlier bytes. Repeated conversions keep the same document ID while the evidence is unchanged. Conversion preserves inventory completeness and returns HTTP 409 for a stale source or a legacy document without a verifiable subject. Regenerate that source before converting it.
