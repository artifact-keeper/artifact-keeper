---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: true
---
- **A WASM plugin installed or reloaded from git with a full commit id as its `ref` is now built from that commit** (#7524, GHSA-xqgf-ff97-4ff4). The commit id was checked for existence, but the plugin was built from the tip of the source's default branch, and a tag or branch named like the commit id was used instead of the commit, while the plugin record showed the id. A 40-digit hexadecimal `ref` now always means that commit: a tag or branch of the same name is not considered, and an id the source does not have is refused with `400`. Tags and branches resolve as before. What to do after upgrading: a plugin that was installed with a commit id may be running a newer build than the one it names, so reload it (`POST /api/v1/plugins/{id}/reload`) to run the pinned commit, and check that the version it reports is the one you reviewed. Loaded plugins are not changed by the upgrade itself.
