---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [swift, conan, sbt, terraform, conda_native, docker, quarantine]
action_required: false
---
- **Routes that describe an artifact now follow its quarantine and scan-policy decision** (#7524, GHSA-6vj6-pw5x-w9px). For an artifact whose download is refused, these routes now answer the same `409` or `403` as the download: Swift `Package.swift` and release metadata, sbt `HEAD`, the Terraform provider package document, the conda `/attestation` route, and `image-inspect`. The image build wizard's base lookup answers "not found" for such an image, and a Conan package search leaves the configuration of such a binary empty. The artifact record routes under `/api/v1/artifacts/{id}` and `/api/v1/repositories/{key}/artifacts/{path}` still show such an artifact, but leave out its stored format metadata until it is released.
