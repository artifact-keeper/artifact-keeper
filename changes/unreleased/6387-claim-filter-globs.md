---
section: Changed
issues: [#6387]
risk: behavior-change
migration: none
affects: [oidc, api]
action_required: true
---
- **CI OIDC identity mapping claim filters now treat `*` and `?` as globs** (#6387). Existing filters containing `*` or `?` now use case-sensitive glob matching instead of literal character matching. only `*` and `?` are wildcards, neither crosses `/` or `@`, and only the top-level filter array keeps any-of semantics. Exact matching stays unchanged for patterns without either wildcard, a glob whose compiled regex exceeds the size limit is rejected when a mapping is saved, and startup logs warn about existing mappings whose filters now use glob semantics; review mappings named by that warning after upgrading.
