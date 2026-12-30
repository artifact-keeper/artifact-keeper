---
section: Security
issues: [#7524]
risk: behavior-change
migration: online
affects: [api, database]
action_required: true
---
- **A WASM plugin can now be signed together with its `plugin.toml`, and a signed plugin no longer reloads to a lower version by itself** (#7524, GHSA-57fx-hfpj-qqmr). `plugin.wasm.sig` covers only the module, so the format key, the capabilities and the limits in `plugin.toml` were not verified, and an older signed build was accepted on reload. A plugin may now ship `plugin.release.sig`, a signature over `plugin.toml` and the module; when it is there it must verify, once one was verified for a plugin, that plugin is refused without one, also after it was deleted, and `PLUGINS_REQUIRE_SIGNED_MANIFEST=true` refuses plugins without it. That setting is off by default, so plugins signed only with `plugin.wasm.sig` keep installing and reloading, with a warning in the log, and installed plugins keep running. Behaviour change: while `PLUGINS_REQUIRE_SIGNED` is on, reloading a plugin whose source now holds a lower version is refused with `409`; pass `allow_downgrade=true` to do it on purpose. What to do after upgrading: ask your plugins' publishers for a `plugin.release.sig`, and turn the setting on once they all ship one, because until then the manifest of a plugin that never shipped one is not protected. Migration 508 adds one small table and touches no existing one. See `docs/operations/wasm-plugin-signing.md`.
