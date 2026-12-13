---
section: Fixed
issues: [#6792]
risk: low
migration: none
affects: [docker, scanning]
action_required: true
---
- **An artifact whose scan is reused from an identical one keeps the full SBOM, so Dependency-Track sees its vulnerabilities** (#6792). When an artifact has the same bytes as one already scanned (a Docker image pushed under a second tag, a re-tag or a promotion), the scan result is copied instead of run again. The copy took the findings but not the package inventory, so the SBOM and the Dependency-Track upload fell back to the vulnerable components alone, with a `pkg:<repository format>` purl for each (`pkg:docker/libssl1.1@...` instead of `pkg:deb/debian/libssl1.1@...`) and `artifact-keeper:scan-completeness=partial`. Dependency-Track matched none of them and showed 0 vulnerabilities. Both copy paths now copy the package inventory with the findings. Artifacts scanned before the upgrade keep their partial SBOM until they are scanned again: `POST /api/v1/admin/rescan-for-inventory` rescans every artifact whose latest scan has no package inventory, and uploads the corrected SBOM to Dependency-Track.
