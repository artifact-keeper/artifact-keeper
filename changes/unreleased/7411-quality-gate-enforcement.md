---
section: Changed
issues: [#7411]
risk: behavior-change
migration: none
affects: [api]
action_required: true
---
- **Quality gates now follow `enforce_on_promotion`, leave suppressed issues out, and count each severity on its own** (#7411). A gate with `enforce_on_promotion: false` used to block promotions anyway, a suppressed issue kept counting, `max_high_issues` counted medium and low issues too, and `max_medium_issues` counted every issue. Suppressing or unsuppressing an issue also updates the artifact's stored issue totals. A suppression lasts until the next run of the check: the same issue then counts again and can block a promotion again until it is suppressed again. The check's own score does not change.
  **Before upgrading, review your gates, because some of them will block less.** A gate with `enforce_on_promotion: false` stops applying to promotions: set it to `true` if you relied on it. A repository's own gate with that setting is still used in place of the global gate, so no gate applies to its promotions. A gate that sets only `max_medium_issues` or `max_high_issues` no longer limits the other severities: set `max_critical_issues` and `max_high_issues` too if it should stop those. Issues suppressed before the upgrade stop counting at the upgrade.
  If a repository has several enabled gates, one enforced on promotion is now used first, then one that blocks, then the oldest. Before, the choice was arbitrary.
  `enforce_on_download` was never enforced. `POST` and `PUT /api/v1/quality/gates` now refuse to turn it on with a 400, so scripts that send `true` must stop doing so. Gates stored with `true` keep working for promotions and can still be edited, and no download is newly refused.
  A minimum on a component that nothing scored still fails, but the violation says `not scored` instead of reporting a score of 0.
