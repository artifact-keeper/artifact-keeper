---
section: Fixed
issues: [#7252]
---
- **A Debian Remote answers 409 for a `dists/` file the Package Age Policy holds, not 502** (#7252). The `dists/` and flat-layout paths mapped every proxy error except a miss to `502 Bad Gateway`, so a held file looked like an upstream outage to apt and to the operator. A hold now answers `409 Conflict` and a rejected file `403 Forbidden`, as on the `pool/` path and in the other formats.
