---
section: Changed
issues: [#6657]
---
- **The scheduled SSO session cleanup reads only the rows it deletes** (#6657). Migration 457 adds an index on `sso_sessions(expires_at)`, built with `CREATE INDEX CONCURRENTLY` so it blocks no reads or writes, and an interrupted build is retried at the next start.
