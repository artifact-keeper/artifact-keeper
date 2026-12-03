---
section: Fixed
issues: [#6639]
---
- **WASM plugins now work on every replica, not only the one that installed them** (#6639). The module was copied only to the installing replica's `PLUGINS_DIR`, other replicas loaded plugins only at startup, and a replica that could not read the file set the shared plugin status to `error`, which then kept every replica from loading it. Install and reload now store the module in the database (migration 459, checked by sha256 on load) with `PLUGINS_DIR` as a local cache; install, enable, disable, reload and uninstall notify every replica, which reconciles its loaded plugins with the `plugins` table (also at startup and every 5 minutes); and a replica that cannot load a plugin logs it and counts `ak_plugin_load_failures_total` without changing the shared status. Plugins installed earlier are stored from the file of a replica that still has it at that replica's next start. See `docs/operations/wasm-plugins-replicas.md`.
