---
section: Fixed
issues: [#6632]
---
- **Database pool metrics stay current during saturation** (#6632). Pool gauges refresh every five seconds without a database query, and new admission metrics show the queue depth and how long requests waited.
