---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [api]
action_required: false
---
- **Installing or reloading a WASM plugin from git no longer follows a symbolic link out of the plugin's source** (#7524, GHSA-x3j2-gr6p-65jf). `plugin.toml`, the WASM module and its signature were read through whatever a link in the source pointed at, before the signature was checked. The manifest and the module must now be regular files inside the source, or links to one, and are refused with `400` otherwise. Every file is also read up to a fixed limit instead of trusting the size it reports: 64 MiB for a module from git, as before, and now 1 MiB for `plugin.toml`, which also applies to ZIP installs.
