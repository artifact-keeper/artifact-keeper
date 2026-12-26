---
section: Changed
issues: [#7137]
risk: behavior-change
migration: none
affects: [quarantine, scanning]
action_required: true
---
- **An upload hold rejected an artifact for any finding, even within the repository's own scan policy** (#7137). A scan that ended the upload-time quarantine period rejected the artifact on any finding, and `rejected` can't be released, even when the repository's own scan policy had a higher `max_severity` and allowed it. So the hold and a severity limit could not be used together, since almost every image has a low finding. When an enabled scan policy of the repository itself takes part, the hold now ends as `released` when no applicable policy, the repository's own or a global one, refuses the artifact. Acknowledged and `info` findings never count against `max_severity`. With global policies only, a disabled policy of the repository, no policy, or when the policy evaluation fails, any finding still rejects, and a policy violation still turns the hold into a permanent quarantine. Artifacts already rejected stay rejected. Contributed by @nicola-preda.
  **Action required:** any enabled repository policy now decides the hold with its `max_severity` (`critical` by default), including one created only for promotion checks (`require_signature`, `min_staging_hours`, `max_artifact_age_days`) or for predicates. On repositories with the quarantine period turned on, review their scan policies: one meant only for promotion now releases held artifacts whose findings stay below its limit.
