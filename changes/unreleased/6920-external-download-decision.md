---
section: Added
issues: [#6920]
---
- **Operators can apply synchronous external download decisions scoped to the caller** (#6920). An optional signed HTTP hook runs after quarantine and scan checks, including proxy-cache downloads and redirects, with bounded timeouts, configurable failure handling, per-caller caching, and decision metrics.
