---
section: Changed
issues: [#7411]
risk: behavior-change
migration: none
affects: [api]
action_required: true
---
- **Quality gates now follow `enforce_on_promotion`, leave suppressed issues out, and count each severity on its own** (#7411). A gate with `enforce_on_promotion: false` used to block promotions anyway, a suppressed issue kept counting, `max_high_issues` counted medium and low issues too, and `max_medium_issues` counted every issue. Suppressing or unsuppressing an issue also updates the artifact's stored issue totals. The check's own score does not change.
  **Before upgrading, review your gates, because some of them will block less.** A gate with `enforce_on_promotion: false` stops applying to promotions: set it to `true` if you relied on it. `max_high_issues` and `max_medium_issues` now compare smaller numbers: lower the limits if you set them to fit the old totals.
  `enforce_on_download` was never enforced. `POST` and `PUT /api/v1/quality/gates` now refuse to turn it on with a 400, so scripts that send `true` must stop doing so. Gates stored with `true` keep working for promotions and can still be edited, and no download is newly refused.
  A minimum on a component that nothing scored still fails, but the violation says `not scored` instead of reporting a score of 0.
