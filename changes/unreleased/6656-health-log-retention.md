---
section: Fixed
issues: [#6656]
---
- **The health log no longer grows without bound** (#6656). The health monitor writes one `service_health_log` row per probed service every minute, and nothing deleted them. A scheduled pass now deletes rows older than `HEALTH_LOG_RETENTION_DAYS` (default 30 days; zero keeps every row), hourly, on one replica, in batches of 5000 rows (at most 100 batches per pass). See `docs/operations/health-log-retention.md`.

  Upgrade note: existing rows older than 30 days are deleted on the first passes after upgrade; set `HEALTH_LOG_RETENTION_DAYS=0` before upgrading to keep them.
