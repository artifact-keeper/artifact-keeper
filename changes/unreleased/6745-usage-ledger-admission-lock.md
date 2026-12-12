---
section: Fixed
issues: [#6745]
---
- **Quota admission no longer deadlocks with raw artifact writers** (#6745). Quota admission serializes on a transaction advisory lock keyed by repository id instead of taking a `repository_usage_ledger` row lock, so it cannot form the `40P01` cycle introduced by deferred ledger flushes when a raw writer commits while admission waits on the same artifact row.
