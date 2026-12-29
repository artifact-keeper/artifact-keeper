---
section: Security
issues: [#7524]
risk: low
migration: none
affects: []
action_required: false
---
- **A WASM plugin reload that only changes `plugin.toml` now reaches every replica** (#7524, GHSA-5c4g-5w7c-32xg). A replica compared only the module when it checked whether a plugin had changed, so after a reload that narrowed a plugin's capabilities or limits, every replica except the one that handled the reload kept the old ones until it restarted. A replica that loaded a plugin at the moment another one reloaded it could also run the new module with the old manifest, and keep doing so. Replicas now compare the manifest as well, and only run a module with a manifest it was stored with. If you changed a plugin's capabilities or limits with a reload, replicas pick them up when they restart on this version.
