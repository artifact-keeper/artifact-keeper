---
section: Fixed
issues: [#6830]
---
- **A very large quarantine duration can no longer overflow when a hold is applied** (#6830). The hold's expiry was the current time plus the configured number of minutes with no bound, so a duration beyond what a timestamp can hold overflowed in the request that applied the hold. The duration is now clamped to five thousand years before it is added (`ak_gates::quarantine::hold_window_millis`), and a Kani proof checks that no value overflows.
