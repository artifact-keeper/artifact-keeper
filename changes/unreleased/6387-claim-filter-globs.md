---
section: Added
issues: [#6387]
---
- **CI OIDC identity mappings can now filter string claims with `*` and `?` globs** (#6387). Exact matching stays unchanged for patterns without either wildcard, malformed globs are refused with `400` when a mapping is created or updated, and startup logs warn about existing mappings whose filters now use glob semantics. Existing filters containing `*` or `?` now use case-sensitive glob matching instead of literal character matching; `*` and `?` do not cross `/` or `@`, only the top-level filter array keeps any-of semantics, and malformed glob patterns are rejected when a mapping is saved, so review mappings named by the startup warning after upgrading.
