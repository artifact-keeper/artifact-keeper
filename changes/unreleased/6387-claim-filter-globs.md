---
section: Changed
issues: [#6387]
risk: behavior-change
migration: none
affects: [oidc, api]
action_required: false
---
- **CI OIDC identity mapping claim filters now treat `*` and `?` as globs** (#6387). Existing filters containing `*` or `?` now use case-sensitive glob matching instead of literal character matching. `*` and `?` do not cross `/` or `@`, only the top-level filter array keeps any-of semantics, and malformed glob patterns are rejected when a mapping is saved. Exact matching stays unchanged for patterns without either wildcard, and startup logs warn about existing mappings whose filters now use glob semantics; review mappings named by that warning after upgrading.
