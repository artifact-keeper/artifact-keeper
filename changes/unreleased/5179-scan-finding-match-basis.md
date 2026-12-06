---
section: Added
issues: [#5179]
---
- **Scan findings now record match basis** (#5179). Each scan and proxy scan finding stores how firmly the version match was established (`version_evaluated`, `no_version_bounds`, `ambiguous_identity`, `engine_reported`, or `unknown` for legacy rows), and the findings API can filter by it.
