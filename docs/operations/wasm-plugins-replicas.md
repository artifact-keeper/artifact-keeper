# WASM plugins with several replicas

Plugins work the same whichever replica you install them through (#6639).

- **Where the module lives.** Installing or reloading a plugin stores its WASM
  module in the database (`plugin_modules`, keyed by plugin and checked by
  sha256 on every load). `PLUGINS_DIR` is only a local cache: a replica uses
  its file while the hash still matches and otherwise loads the stored copy
  and rewrites the file. Each replica may have its own `PLUGINS_DIR`, and it
  need not survive a restart.
- **How replicas follow a change.** Install, enable, disable, reload and
  uninstall publish a notification (`ak_plugin_changed_v1`). Every replica
  then reconciles its loaded plugins with the `plugins` table: it loads active
  plugins it does not have (or whose module changed) and unloads the rest. It
  also reconciles at startup, whenever its notification connection is
  re-established, and every 5 minutes, so a missed notification converges.
- **When a replica cannot load a plugin.** It logs `Could not load plugin on
  this replica` with the reason and counts
  `ak_plugin_load_failures_total{plugin}`. The plugin's status, which is
  shared, is not changed: another replica may load it fine. Before #6639 a
  replica without the file set the plugin to `error` for every replica.

## Upgrading

Plugins installed before this change have no stored module yet. At its next
start, each replica stores the module of every plugin whose file it still has,
so restart the replica that installed them (or any replica with a shared
`PLUGINS_DIR`) first. A plugin that an earlier version set to `error` because
another replica lacked its file stays `error` until you enable it again
(`POST /api/v1/plugins/{id}/enable`) once its module is stored.
