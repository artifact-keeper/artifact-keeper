---
section: Fixed
issues: [#7712]
risk: behavior-change
migration: none
affects: [scanning, api]
action_required: false
---
- **A promotion counts low findings when the scan policy threshold is `low`** (#7712). The download of such an artifact was refused, while the promotion result said that no finding was above the policy threshold. The promotion now reports a `cve-severity-threshold` violation for low findings, and both gates decide which severities count in the same place. A low finding is a warning on promotion, as a medium one already is: it is listed in the result and the history, and the artifact is still promoted. Only critical and high findings refuse a promotion.
