---
section: Fixed
issues: [#6589]
---
- **A virtual repository answers a member Remote's upstream-limit refusal from its OCI and metadata walks, not a generic 503** (#6589). When no member serves and a member Remote refused the fetch by its own upstream limits (#6400), an OCI virtual's blob and manifest pulls, and the npm packument, PyPI simple index and JSON API, first-match metadata, merged index (Helm, CRAN, Hex, Bazel) and Cargo, Conda and VS Code walks now answer that refusal: `429` with `Retry-After` (`TOOMANYREQUESTS` on `/v2`) for a spent `bytes_per_day`, `502 UPSTREAM_OBJECT_TOO_LARGE` for an object over `max_object_bytes`. A direct pull from an OCI Remote answers the same instead of `503 UNAVAILABLE`. A lower member that serves still wins.
