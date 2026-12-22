---
section: Fixed
issues: [#7159]
affects: [docker, remote]
---
- **The startup hollow-tag check no longer flags Remote Docker/OCI repositories, and counts tags instead of repositories** (#7159). Every start warned that cached images in pull-through Remotes "stay unpullable until re-migrated": an index cached without the child manifests of platforms nobody pulled, or a manifest whose layers the client already had, matched the check, although the Remote fetches either from its upstream on first request. Remote repositories are now skipped; local and staging repositories are checked as before. `hollow_tags` in the warning and `hollow_tags_flagged` in the summary also counted repositories; they now count hollow tags.
