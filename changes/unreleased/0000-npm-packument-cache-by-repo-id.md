---
section: Security
issues: [#0000]
risk: low
migration: none
affects: [npm]
action_required: false
---
- **Cached npm package metadata is no longer served for a different repository that reuses a repository's key** (#0000, GHSA-r6vp-hhh9-xm97). The npm metadata cache was keyed by repository key, so after a key was reused it could answer with the previous repository's package metadata; entries are now tied to the repository itself.
