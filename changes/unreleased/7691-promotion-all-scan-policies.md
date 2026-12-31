---
section: Fixed
issues: [#7691]
risk: behavior-change
migration: none
affects: [scanning, api]
action_required: false
---
- **A promotion now answers to every enabled scan policy of the source repository** (#7691). The download gate applied all policies that match a repository, its own and the global ones, but a promotion read only one of them. A global policy was ignored as soon as the repository had one of its own, and between two policies of the same repository the physical row order decided, so saving a policy again without a change could turn a refused promotion into a successful one. A promotion now takes the strictest value of each setting (severity, unscanned and uncataloged artifacts, staging time, age, signature) over all of them. A promotion that passed because a repository policy hid a stricter global one is refused after the upgrade. License policies still apply one at a time, the repository's own before the global one, and between several the newest now applies.
