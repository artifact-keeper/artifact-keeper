---
section: Fixed
issues: [#7683]
risk: low
migration: none
affects: [scanning, api]
action_required: false
---
- **SPDX SBOMs carry a valid `created` timestamp and the required `DESCRIBES` relationship** (#7683). The official SPDX tools rejected them: `creationInfo.created` was written with fractional seconds and a `+00:00` offset, which SPDX 2.3 does not allow, and artifact SBOMs had no `DESCRIBES` relationship. The timestamp now has the form `YYYY-MM-DDThh:mm:ssZ`, in environment SBOMs too, and an artifact SBOM describes each of its packages, or `NOASSERTION` when it has none. Stored SBOMs keep their old content until they are generated again.
