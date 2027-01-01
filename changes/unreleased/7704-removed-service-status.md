---
section: Fixed
issues: [#7704]
risk: low
migration: none
affects: [api]
action_required: false
---
- **The Monitoring page no longer shows services that were removed from the configuration** (#7704). The last status of a service that is no longer checked stayed on the page and was counted as unhealthy. `GET /api/v1/admin/monitoring/alerts` now returns only the services the health monitor checks. The stored status and the health log are kept.
