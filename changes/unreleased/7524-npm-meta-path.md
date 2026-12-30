---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [npm, remote, virtual]
action_required: false
---
- **An npm `/-/` request can no longer reach another path on the upstream registry** (#7524, GHSA-85h2-35qc-rw8f). On Remote repositories, and Virtual ones with a Remote member, `/npm/{repo}/-/...` forwards registry endpoints such as search, signing keys and attestations. A path with `..` in it, plain or percent-encoded, left that namespace and could fetch a package file without the curation rules, the package age checks, the hold and the scan that the tarball route applies. Such a path is now answered with 400 and nothing is sent upstream. So is one with an empty segment, a backslash, `;`, `?`, `#` or a control character in it. The endpoints that npm, pnpm and yarn use work as before.
