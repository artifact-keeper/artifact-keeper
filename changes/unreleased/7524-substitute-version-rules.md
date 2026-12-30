---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [npm, pypi, remote, virtual]
action_required: false
---
- **A curation rule that blocks an npm or PyPI version now also applies when the age gate serves that version in place of a newer one** (#7524). When a requested version is too young, a Remote with the age gate on can serve the newest older version it has. Only the requested version was checked against the rules, so a version that answers `403` when asked for by name could be served this way. The download now answers `403` with `curation_blocked`. Through a Virtual, the rules of the Virtual and of the member that offers the older version both count. The gate does not look for a still older version that the rules allow.
