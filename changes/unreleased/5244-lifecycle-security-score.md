---
section: Fixed
issues: [#5244]
---
- **Deleted artifacts no longer leave their scan results behind** (#5244). A repository's grade and finding counts could keep the findings of artifacts deleted in bulk until its next scan. A lifecycle sweep now recalculates the score once its fan-out completes, resumed sweeps included, because the `artifact.deleted` events it publishes can be dropped by the event bus on a big sweep. A Helm chart delete, a `conan remove` and an Incus image delete, which publish no such event, recalculate it in the background. The scan listings (`GET /api/v1/security/scans` and a repository's scans) also leave out the scans of a soft-deleted artifact. One artifact's own scans stay listed, so an admin still sees them before a restore from the trash.
