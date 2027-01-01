---
section: Fixed
issues: [#7697]
risk: low
migration: none
affects: [docker, remote]
action_required: false
---
- **The storage breakdown counts a cached container image once** (#7697). The manifests that a remote Docker repository caches were counted both as stored artifacts and as proxy artifacts, and set the repository's last upload although nothing was uploaded. They are now counted as proxy artifacts only. The daily per-repository snapshot follows the same rule, so the artifact count of a remote Docker repository drops once in its trend.

  The artifact total on the dashboard still includes these manifests. It comes from counters in the database and needs a migration, which follows in a later release.
