---
section: Fixed
issues: [#7342]
risk: none
migration: none
affects: [npm]
action_required: false
---
- **Scoped npm packument requests with a percent-encoded `@` (`/%40scope/pkg`) now return the packument instead of `400`** (#7342). Axum matches the literal `@` in `/:repo_key/@:scope/:package` before percent-decoding, so requests where a proxy or client leaves `@` encoded as `%40` while decoding `%2F` to `/` fell through to `get_version_metadata` and failed `validate_package_name` with `Scoped package name must have exactly one '/'`. `get_version_metadata` now rebuilds and validates `@scope/pkg` via `encoded_at_scoped_package_name` and delegates to `get_package_metadata_cached`.
