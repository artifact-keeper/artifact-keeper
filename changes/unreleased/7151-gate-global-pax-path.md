---
section: Security
issues: [#7151]
risk: low
migration: none
affects: [remote, scanning, pypi, npm]
action_required: false
---
- **Proxied tars whose global pax header renames, relinks or resizes later members are refused by the scan-on-proxy gate** (#7151). Python's tarfile, which pip unpacks sdists with, applies a global pax `path`, `linkpath` and `size` to every later member, so with a global `path` two differently named files land on one path and the last one wins, and node-tar applies a global `linkpath`. The metadata check and the scan extractor read such a header as an ordinary entry. A tar whose global pax header carries `path`, `linkpath`, `size` or a `GNU.sparse.` record no longer establishes an identity: under `fail_closed` it is withheld (423) and under `fail_open` it is served `pending`, as an archive with a repeated path is. A global `comment` (what `git archive` writes) is still accepted, and none of 136 published archives checked (npm, PyPI, crates.io, RubyGems, Alpine, conda, pub, CRAN, Hex) has a global pax header at all.
