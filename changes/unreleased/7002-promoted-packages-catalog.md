---
section: Fixed
issues: [#7002]
---
- **New promotions register packages in the target catalog** (#7002). Single, bulk and approved promotions now list OCI tags, Cargo crates and packages served by the PyPI, npm and Maven handlers, including Poetry and Jupyter. Earlier promotions are unchanged. `POST /api/v1/admin/packages/backfill` can repair Cargo, Maven and Gradle entries, but does not cover PyPI, npm or OCI.
