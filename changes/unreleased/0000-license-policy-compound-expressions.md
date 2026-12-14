---
section: Security
issues: [#0000]
risk: behavior-change
migration: none
affects: [scanning, conda_native]
action_required: false
---
- **License policies now deny a package whose license expression names a denied license alongside other licenses** (#0000, GHSA-2jfp-mc9m-x79q). A compound license declaration was compared as one string, so a denied license combined with another one was not caught; every license in the expression is now checked, which can refuse packages that passed before.
