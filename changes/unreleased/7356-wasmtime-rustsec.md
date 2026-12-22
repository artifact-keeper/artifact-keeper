---
section: Security
issues: [#7356]
risk: low
migration: none
affects: []
action_required: false
---
- **The WASM plugin runtime moves to wasmtime 48.0.12** (#7356). wasmtime 48.0.11 is affected by 3 RustSec advisories (RUSTSEC-2026-0691, 0692 and 0693): a guest can abort the host through a nested Wasm entry on an async fiber, Winch table operations can desynchronise the native stack pointer, and GC on another thread can corrupt the GC heap. 48.0.12 is the patched release in the same line, no API or behaviour change for plugins.
