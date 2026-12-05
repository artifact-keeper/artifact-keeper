---
section: Security
issues: [#6843]
---
- **The WASM plugin runtime moves to wasmtime 36.0.24** (#6843). wasmtime 36.0.22 is affected by 9 RustSec advisories published on 2026-12-05 (RUSTSEC-2026-0633, 0634, 0637 to 0640, 0642, 0646 and 0648), including memory corruption, guest stack overflow and host segfault issues reachable from guest code. 36.0.24 is the patched release in the same line; no API or behaviour change for plugins.
