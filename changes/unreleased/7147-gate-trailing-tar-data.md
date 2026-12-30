---
section: Security
issues: [#7147]
risk: low
migration: none
affects: [remote, scanning, npm]
action_required: false
---
- **Proxied tarballs with entries after a single zero block or an unreadable header are refused by the scan-on-proxy gate** (#7147). The metadata check and the scan extractor stop at the first zero block, and at a header that does not read, while npm reads on until two zero blocks in a row and skips a bad header, so it installed files that were never scanned. A tar with at least one entry that has anything other than zero padding past that point no longer establishes an identity: under `fail_closed` it is withheld (423) and under `fail_open` it is served `pending`, as an archive with a repeated path is. None of 136 published archives checked (npm, PyPI, crates.io, RubyGems, Alpine, conda, pub, CRAN, Hex) has data there.
