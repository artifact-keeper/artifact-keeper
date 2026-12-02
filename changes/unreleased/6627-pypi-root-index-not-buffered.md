---
section: Fixed
issues: [#6627]
---
- **A PyPI Remote no longer buffers an oversized upstream root index on every `/simple/` request** (#6627). The upstream root index (pypi.org's is about 49 MB) was fetched under the 128 MiB large-metadata ceiling and reservation, then discarded because it is above the 10 MiB parse cap, on every request including cache hits. It is now fetched under the parse cap itself, so the read stops once the cap is crossed and reserves 10 MiB of the shared metadata budget instead of 128 MiB; a cached entry already over the cap is skipped from its sidecar size without reading it; and the "too large" verdict is remembered for the index's cache TTL, so later requests neither read the upstream nor the cache again. The root index still lists the projects the repository knows locally.
