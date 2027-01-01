---
section: Fixed
issues: [#7705]
risk: behavior-change
migration: none
affects: [api, web-ui]
action_required: false
---
- **A quality gate limit outside its range answers 400 and names the field** (#7705). `POST /api/v1/quality/gates` and `PUT /api/v1/quality/gates/{id}` answered 500 for a minimum score above 100 or below 0, and accepted a negative issue limit, which no artifact can meet. Scores must now be between 0 and 100 and issue limits 0 or more; `null` still means no limit. A gate already stored with a negative limit still loads and can be edited or deleted; only a changed limit is checked.
