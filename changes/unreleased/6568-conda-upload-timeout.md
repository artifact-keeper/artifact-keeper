---
section: Fixed
issues: [#6568]
---
- **Slow Conda package uploads can now exceed the global request timeout** (#6568). Package uploads via `PUT` keep their size, progress, and per-principal concurrency limits.
