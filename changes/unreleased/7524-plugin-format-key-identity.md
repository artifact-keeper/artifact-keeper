---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **A WASM plugin that changed its format key on reload no longer stays active under the old key** (#7524, GHSA-86mv-2q8m-6hq9). After a reload whose `plugin.toml` named another format key, the replica that handled the reload kept the previous version of the plugin bound to the old key, and disabling or uninstalling the plugin did not remove it; only a restart did. A plugin is now reachable under one key only, and all of its entries go when it is disabled or uninstalled. Behaviour change: a reload that would change the format key is refused with `400`, because repositories and the format list refer to the key; to change it, uninstall the plugin and install it again.
