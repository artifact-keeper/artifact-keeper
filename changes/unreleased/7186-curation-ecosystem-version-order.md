---
section: Security
issues: [#7186]
risk: behavior-change
migration: none
affects: [pypi, npm, remote, virtual]
action_required: false
---
- **Curation version constraints on PyPI and npm repositories follow the ecosystem's version ordering** (#7186, GHSA-mgvw-7cm5-2jcr). Version-bounded curation rules compared versions with a generic ordering that ranked pre-releases above their release and treated alternative spellings of one version as different versions, so a rule could miss versions it was written to cover; PyPI rules now use PEP 440 ordering and npm rules SemVer precedence.
