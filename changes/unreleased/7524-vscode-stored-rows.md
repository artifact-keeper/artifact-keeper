---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [vscode, remote, scanning]
action_required: false
---
- **A VS Code Remote applies its scan gate and curation rules to extensions it stores itself** (#7524, GHSA-c8qw-c33j-6rgx). On the legacy `/extensions/{publisher}/{name}/{version}/download` route, an extension that was imported by a migration or replicated to a Remote now gets the same scan answer as a proxied one when scan-on-proxy is enabled: `403` for a blocked verdict, `423` while a fail-closed scan has no result, and an `X-AK-Scan` header otherwise. Under `fail_closed`, a stored extension over the 200 MiB scan limit, or one with two entries at the same path, stays at `423`. The Remote's curation rules are now also checked for such an extension, and a blocked one answers `403 curation_blocked`. Hosted repositories are not affected.
