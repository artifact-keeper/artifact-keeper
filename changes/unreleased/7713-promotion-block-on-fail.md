---
section: Fixed
issues: [#7713]
risk: behavior-change
migration: none
affects: [scanning, api]
action_required: false
---
- **Promotion honours the scan policy option `block_on_fail`** (#7713). With "Block on scan failure" enabled, an artifact whose scan had failed could not be downloaded from the staging repository but could be promoted, and the copy was then served from the release repository. A promotion is now refused with a `block-on-fail` policy violation in exactly the cases a download is: the latest scan of any scanner failed, even if another scanner completed. A scanner that does not apply to the format does not count, and a later completed scan by the same scanner clears it. An administrator can still override with `skip_policy_check`. Only policies with the option enabled are affected.
