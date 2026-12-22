---
section: Added
issues: [#6920]
---
- **Operators can apply synchronous external download decisions scoped to the caller** (#6920). An optional signed HTTP hook runs after quarantine and scan checks, including proxy-cache downloads and redirects, with one decision budget per request, configurable failure handling, content-keyed per-caller caching, OCI error envelopes, and decision metrics. Push-capable hosted blob HEAD probes remain exempt, MCP refusals preserve the reason, and denied proxy downloads are not counted.
