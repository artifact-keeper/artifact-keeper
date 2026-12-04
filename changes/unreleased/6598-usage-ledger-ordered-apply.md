---
section: Fixed
issues: [#6598]
---
- **Writes to two repositories in opposite order no longer deadlock on `repository_usage_ledger`** (#6598, originally #5084). The usage triggers used to take each repository's ledger row lock at the artifact INSERT, so two multi-repository transactions that touched the same pair in opposite order could deadlock (`40P01`). Deltas are now queued per transaction and applied once at commit in repository-id order, so writes that reach the ledger only through the triggers take its rows in the same global order and cannot form a ledger-row cycle; single-repository writes still take exactly one row, and rollback still discards the charge with the write. Quota admission still locks a ledger row before its write, in statement order, so admissions are not covered by this ordering (#6745).

  Two side effects, tracked in #6745: an admission no longer waits behind an in-flight write that bypasses admission, so a quota can be overshot by at most that write's in-flight bytes; and a counted write running at REPEATABLE READ or SERIALIZABLE can now fail at COMMIT with `40001` instead of at its INSERT (every built-in writer uses READ COMMITTED).
