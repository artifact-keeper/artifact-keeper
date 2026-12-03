---
section: Fixed
issues: [#6568]
---
- **Slow Conda package uploads can now exceed the global request timeout** (#6568). Package uploads via `PUT` and `POST` keep their size limit and are subject to the upload progress deadline and per-principal concurrency limit.
