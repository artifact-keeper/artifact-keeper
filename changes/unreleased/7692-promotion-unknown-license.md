---
section: Fixed
issues: [#7692]
risk: behavior-change
migration: none
affects: [api, scanning]
action_required: false
---
- **A promotion no longer reports the license as allowed when no license is known** (#7692). This affects artifacts without an SBOM or whose SBOM lists no license. The result now carries a warning if the license policy has "Allow Unknown Licenses" off, or if a promotion rule has a list of allowed licenses. **The warning does not refuse the promotion**, not even with the policy action `block`, and it does not fail the rule. The SBOMs of npm, NuGet, Cargo and RubyGems packages and of PyPI source distributions currently show no license even when the package declares one, so refusing would stop well licensed packages. A license policy or an allowed list is therefore not enforced for an artifact without a known license. Licenses that are known are enforced as before: a denied one, or one that is not on the list, is still refused under the action `block` or by a rule. The dry run of a rule lists the same warnings in a new `warnings` field.
