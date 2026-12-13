---
section: Security
issues: [#0000]
risk: low
migration: none
affects: [cargo]
action_required: false
---
- **Cached Cargo index entries are no longer served for a different repository that reuses a repository's key** (#0000, GHSA-r6vp-hhh9-xm97). The Cargo index cache was keyed by repository key, so for a few minutes after a key was reused it could answer with the previous repository's crate metadata; entries are now tied to the repository itself, and a promotion refreshes them.
