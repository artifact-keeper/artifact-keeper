---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **A WASM plugin call now ends at the plugin's timeout** (#7524, GHSA-jhx8-7rgm-gwff). `timeout_secs` in `plugin.toml` only set how much a plugin could compute. A call that waited instead used none of that budget and could hold an upload or an `/ext` request open for as long as it liked, and a call that computed a lot kept a server thread to itself until it was done. Every call is now stopped one second after its timeout, and gives other requests a turn while it computes. Behaviour change: a plugin that takes longer than its timeout, which can happen on a heavily loaded server, now fails with an error; raise `timeout_secs` (up to 300) in its manifest if it needs more. A plugin can also draw at most 64 KiB of random bytes per WASI call, instead of 64 MiB, and can no longer create network sockets, which it could never connect.
