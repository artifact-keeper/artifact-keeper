---
section: Added
issues: [#7472]
risk: none
migration: online
affects: [scanning, api, database]
action_required: false
---
- **A scan policy can report findings above its `max_severity` without blocking (`block_on_severity: false`)** (#7472). Findings above a policy's threshold always refused the download and blocked the promotion, so the only ways to let an artifact through while its findings were being assessed were acknowledging each finding, an admin `skip_policy_check`, or no scanning at all. With `block_on_severity: false` the findings are still graded and reported (in `policy_violations`, `promotion_history` and the `ARTIFACT_PROMOTED` audit event) but neither the download nor the promotion is refused for them; the policy's other checks still block. The field defaults to `true`, so existing policies are unchanged. Migration 494 adds the column.
