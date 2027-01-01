---
section: Fixed
issues: [#7703]
risk: low
migration: none
affects: [api]
action_required: false
---
- **Storage growth no longer shows +100% on an installation younger than the period** (#7703). Without a snapshot from the start of the period, growth was measured from zero bytes. It is now measured from the oldest snapshot in the period, and `period_start` in the answer of `GET /api/v1/admin/analytics/storage/growth` is the date of that snapshot. With a single snapshot the growth is 0%.
