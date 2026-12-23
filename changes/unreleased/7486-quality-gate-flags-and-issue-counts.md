---
section: Fixed
issues: [#7486, #7411]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **A quality gate with `enforce_on_promotion` off no longer blocks promotions, suppressed issues stop counting, the high and medium limits count their own severity, and a missing component score no longer reads as 0** (#7486, #7411). The flag was stored and never read, so every enabled gate ran on promotion. Both promote routes now skip the applicable gate when it is off. The flag is read on the gate that applies (the repository's, else the global one). A repository gate with it off does not fall back to the global gate, and the admin evaluate endpoint still runs it. `enforce_on_download` is still not enforced.

  Suppressing or unsuppressing an issue now recalculates the artifact's health in the same transaction, without moving `last_checked_at`. `total_issues` and `critical_issues` count only unsuppressed issues of each check's latest result. A suppression carries over to the issue with the same category, title and location when the check runs again, so it also survives an in-place re-upload. An issue of an older run of its check counts nowhere, and suppressing or unsuppressing one now answers 409. A check result and its issues are written in one transaction.

  `max_high_issues` compared every issue below critical and `max_medium_issues` the total, so medium and low findings failed both. They now compare the unsuppressed high and medium counts, and the `max_medium_issues` message says `Medium` instead of `Total`. A `min_security_score`, `min_quality_score` or `min_metadata_score` above 0 on an artifact with no such score is now a `not scored` violation that still fails the gate, as an unrated health does (#5656), instead of a comparison against 0. A minimum of 0 is still met.

  Upgrade: a gate with `enforce_on_promotion: false` stops blocking promotions, and a gate with `max_high_issues` or `max_medium_issues` may now pass artifacts it refused before. Existing suppressions take effect in the gate at once, while a health row's `total_issues` and `critical_issues` catch up on the artifact's next check or suppression. Contributed by @nicola-preda.
