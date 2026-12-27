---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: true
---
- **A WASM plugin whose install was refused is no longer loaded, and deleting a plugin removes its format key** (#7524, GHSA-4553-69mp-mgc2). An install refused with `409` because its format key was already taken still left the plugin stored as active, and replicas loaded it at their next check. The plugin, its module and its format key are now stored together or not at all. `DELETE /api/v1/plugins/{id}` left a WASM plugin's format key behind, which blocked installing it again; it now removes the key, and a key left behind earlier can be taken by a new install. Behaviour change: deleting a WASM plugin while repositories use its format is refused with `409` unless `force=true` is passed, and needs the plugin system to be enabled. To update a plugin installed from a ZIP file or a pinned Git tag, no longer delete it first: install the new version over it with `POST /api/v1/plugins/install/zip` or `/install/git`. When the name and the format key are the same this now replaces the plugin, which keeps its id and its configuration, and stays disabled if it was, where it used to answer `409`; the versions are not compared, so an older one is accepted too; deleting and installing still works with `force=true` on the delete. The web UI has no `force` option, so there a plugin whose format is in use can be updated by installing the new version, but not removed. What to do after upgrading: look at `GET /api/v1/plugins` for plugins whose install had failed, and delete them.
