---
section: Fixed
issues: [#7681]
risk: behavior-change
migration: none
affects: [api, web-ui]
action_required: false
---
- **A threshold of a quality gate can be removed by editing the gate** (#7681). `PUT /api/v1/quality/gates/{id}` accepted `null` for a threshold but kept the old limit, so the gate went on warning or blocking on it. `null` now removes any of the seven thresholds, and the description. A field that is left out keeps its value, as before. An API client that sends `null` to mean "no change" must leave the field out instead.
