---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [go, mcp, remote, virtual]
action_required: true
---
- **Curation can no longer be turned on for a Remote or Virtual whose format ignores it** (#7524, GHSA-gw38-rxjj-26jv). `PATCH /api/v1/repositories/{key}` accepted `curation_enabled: true` for every format, but Go and the other formats without curation support never evaluated the rules, so a block rule had no effect. The request now answers `400`. Cargo, Maven, Gradle, npm, NuGet, OCI, PyPI and VS Code repositories, their aliases, and Composer (where the rules filter upstream search results, not downloads) still accept it, and so does every hosted or staging repository.

  An MCP registry holds servers through its own approval policy and never read this setting, so it refuses it too. A configuration document that turns curation on for such a repository now fails its plan, and nothing is written.

  **Action:** a repository that already has the setting on keeps it, and its rules still have no effect on a format that ignores them. List yours with `SELECT key, format FROM repositories WHERE curation_enabled AND repo_type IN ('remote', 'virtual')`. For any whose format is not named above, protect downloads another way, for example with an upstream filter or by blocking the package at the upstream, and turn the setting off.
