---
section: Fixed
issues: [#7603]
risk: low
migration: none
affects: [api, web-ui]
action_required: false
---
- **The dashboard counts people as users, not service accounts** (#7603). `total_users` in `GET /api/v1/admin/stats` and in the daily snapshot, and the metric `ak_users_total`, now match the Users page.
