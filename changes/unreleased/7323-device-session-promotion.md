---
section: Fixed
issues: [#7323]
risk: low
migration: none
affects: [tokens, cli]
action_required: false
---
- **CLI device sessions granted `promote:artifacts` can now promote artifacts and reject staged artifacts** (#7323). These operations previously returned 403 because only API tokens could use the scope. Unscoped sessions still require an administrator.
