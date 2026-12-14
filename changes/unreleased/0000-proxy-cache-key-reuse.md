---
section: Security
issues: [#0000]
risk: low
migration: none
affects: [remote, storage]
action_required: false
---
- **A repository that takes over another repository's former key no longer serves that repository's cached upstream files** (#0000, GHSA-r6vp-hhh9-xm97). The proxy cache was stored by repository key, so after a Remote was renamed or deleted, a new repository created with its key could serve the old repository's cached files, and package files that never revalidate could be served indefinitely. A renamed repository now takes its cache with it to the new key, any cached content left under a key is removed before a repository can claim that key, and a download that finishes after its repository was renamed or deleted is no longer cached under the old key.
