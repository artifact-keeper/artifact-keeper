---
section: Security
issues: [#6931]
---
- **serde_json moves to 1.0.157** (#6931). 1.0.154 is affected by two RustSec advisories published on 2026-12-06: RUSTSEC-2026-0650 (parsing a `Value` from untrusted input can overflow the stack) and RUSTSEC-2026-0649 (deserializing a `RawValue` from a `Map` skips JSON validation). 1.0.157 is the patched release; only the lockfile changes, and no configuration change is needed.
