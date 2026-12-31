---
section: Security
issues: [#7747]
risk: none
migration: none
affects: [scanning]
action_required: false
---
- **The OpenSCAP service reads at most 64 KiB of an image's `os-release` file** (#7747). It read the file line by line without a limit, so an image with a very large `os-release` on a single line could use up the service's memory. Real files are far smaller, so scan results do not change.
