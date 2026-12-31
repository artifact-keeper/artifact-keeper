---
section: Fixed
issues: [#7654]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **A rejected artifact can no longer be promoted** (#7654). `POST /api/v1/promotion/repositories/{key}/artifacts/{artifact_id}/reject` only wrote a line in the promotion history, so the artifact could still be promoted afterwards. The single, bulk and approval routes now refuse it with an `artifact-rejected` policy violation that gives the reviewer's reason, and evaluating a promotion rule reports it as failing. A rejection applies to the content that was rejected: uploading other content over the artifact clears it, and uploading the same content again does not. For a container image it also covers the other tags of the same manifest and any index that contains it. To promote rejected content anyway, an administrator sets `skip_policy_check`, the override that already exists for the promotion policy and is recorded in the history. Rejections made before this release did not record the content, so they count as long as the artifact has not been written since.
