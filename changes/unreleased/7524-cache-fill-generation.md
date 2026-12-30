---
section: Security
issues: [#7524]
risk: none
migration: none
affects: [api, tokens, vscode, maven]
action_required: false
---
- **A cache lookup that overlaps a change no longer stores the old value** (#7524, GHSA-q435-hgxc-x6x3). A lookup that read the database just before a permission was removed or a repository was made private could store that value after the caches had been cleared, and keep it for up to a minute. The same holds for API tokens when the invalidation listener reconnects, and for the VS Code and Maven age-gate decisions. Such a result is now used for its own request only.
