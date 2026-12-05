---
section: Security
issues: [#6843]
---
- **The WASM plugin runtime moves to wasmtime 48.0.11** (#6843). wasmtime 48.0.10 is affected by 14 RustSec advisories published on 2026-12-05 (RUSTSEC-2026-0633 to 0643 and 0646 to 0648), including memory corruption, guest stack overflow and host segfault issues reachable from guest code. 48.0.11 is the patched release in the same line; no API or behaviour change for plugins.
