---
section: Fixed
issues: [#7682]
risk: behavior-change
migration: none
affects: [scanning, quarantine]
action_required: false
---
- **Changing, disabling or deleting a scan policy releases the files that only that policy held** (#7682). Such a file kept answering 403 until it was rescanned or released by hand. The server now evaluates the scan-policy holds in the scope of the policy again, in the background, and releases those that no enabled policy refuses. Holds by an administrator, an upload period or an unrecorded source and rejections stay, and so does a hold whose evaluation fails. Each release is in the audit log with `released_by: policy_change`. Holds left over from policies that were disabled or deleted before the upgrade are not released by the upgrade itself; the next change to a policy with the same scope, even one that changes nothing, releases them.
