---
section: Fixed
issues: [#6568]
---
- Conda package uploads via `PUT` can now exceed the global request timeout while continuing to send data. Upload size and progress limits still apply.
