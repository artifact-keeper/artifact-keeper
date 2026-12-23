---
section: Fixed
issues: [#7461]
---
- **A database error in a virtual repository's per-member read check now answers 503, not 404** (#7461). The check dropped the member on any lookup error, so a pool timeout on a one-member virtual (seen on a PyPI virtual during a parallel `uv pip install`) emptied the member set and answered 404 "Virtual repository has no accessible members", which pip and uv treat as final. The error now fails the request with the same retryable `503 POOL_EXHAUSTED` the visibility query and the rest of the path already use; it still fails closed. Remaining gap after #4308.
