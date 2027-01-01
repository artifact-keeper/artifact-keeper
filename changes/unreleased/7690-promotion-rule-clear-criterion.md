---
section: Fixed
issues: [#7690]
risk: behavior-change
migration: none
affects: [api, web-ui]
action_required: false
---
- **A criterion of a promotion rule can be removed by editing the rule** (#7690). `PUT /api/v1/promotion-rules/{id}` accepted `null` for a criterion but kept the old value, so the rule went on refusing promotions for it. `null` now removes the maximum CVE severity, the allowed licenses, the minimum staging hours, the maximum artifact age or the minimum health score. A field that is left out keeps its value, as before. An API client that sends `null` to mean "no change" must leave the field out instead.
