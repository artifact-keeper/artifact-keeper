---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [scanning, quarantine]
action_required: false
---
- **A promotion is refused when a scan finds a blocking problem while the artifact is being copied** (#7524, GHSA-3637-345m-6f46). The promotion policy ran only before the copy, so a scan of the same content that completed with a blocking finding during the copy did not stop the promotion. The policy now runs again where the copy is recorded: a promotion it blocks answers 409 and nothing reaches the target. `skip_policy_check` skips this check as it skips the one before the copy. This completes the fix for this advisory, which shipped in 1.13.4 without this check.
