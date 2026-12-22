---
section: Fixed
issues: [#7349]
risk: low
migration: none
affects: [maven, remote, virtual, api]
action_required: false
---
- **A Remote Maven repository's grouped Artifacts view totals each version from its cached files instead of showing the `.pom` size and `0 downloads`, and a Virtual over it lists those versions again** (#7349, artifact-keeper/artifact-keeper-web#1327). `GET /api/v1/repositories/{key}/artifacts?group_by=maven_component` built each Remote component from its `packages` row, whose `size_bytes` is the one file the version was indexed from and whose `download_count` column is never incremented (#5419). A component now takes `size_bytes` and `download_count` as the sum of the cached files it lists, the same per-file sizes and proxy download counts the flat listing reports. Checksum sidecars (`.sha1`, `.md5` and the like) and `maven-metadata.xml` stay in `artifact_files` but are left out of the totals, as hosted Maven stores them without an artifact row. On a Virtual, a version only a Remote member holds has no `artifacts` rows, so it was dropped and pages came back short or empty while `has_more` was true. Those versions are now built from the Remote member's catalog and cache with the same totals.
  Trade-off: a component with nothing cached still reports the stored count (0), because the field stays non-null for older web UIs, downloads of evicted files drop out of the total, as in the flat listing, and only the first 64 cached files of a version are listed and counted. Contributed by @nicola-preda.
