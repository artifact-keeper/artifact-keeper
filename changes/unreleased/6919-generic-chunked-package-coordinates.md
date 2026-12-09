---
section: Fixed
issues: [#6919]
risk: low
migration: none
affects: [generic]
action_required: false
---
- **Chunked uploads to a generic repository now appear in Packages under the same name and version as ordinary uploads** (#6919). Both read `<name>/<version>/<file...>` when coordinates are omitted. Explicit coordinates still win, and shorter paths remain unversioned unless a version is supplied.

  To repair older uploads without transferring their bytes again, run `POST /api/v1/admin/packages/backfill?repository_key=<key>`. The repair uses completed upload sessions to distinguish affected files from intentionally unversioned ones.
