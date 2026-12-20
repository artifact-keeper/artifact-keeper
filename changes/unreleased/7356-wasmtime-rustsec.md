---
section: Security
issues: [#7356]
---
- **The WASM plugin runtime moves to wasmtime 36.0.25** (#7356). wasmtime 36.0.24 is affected by 2 RustSec advisories (RUSTSEC-2026-0691 and 0693; 0692 does not affect the 36.x line): a guest can abort the host through a nested Wasm entry on an async fiber, and GC on another thread can corrupt the GC heap. 36.0.25 is the patched release in the same line, no API or behaviour change for plugins.
