---
section: Added
issues: [#6387]
---
- **CI OIDC identity mappings can now filter string claims with `*` and `?` globs** (#6387). Exact matching stays unchanged for patterns without either wildcard, malformed globs are refused with `400` when a mapping is created or updated, and startup logs warn about existing mappings whose filters now use glob semantics.
