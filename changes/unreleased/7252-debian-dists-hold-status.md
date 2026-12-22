---
section: Fixed
issues: [#7252]
---
- **A Debian Remote answers 409 for a `dists/` file the Package Age Policy holds, not 502** (#7252). The `dists/` and flat-layout paths mapped every proxy error except a miss to `502 Bad Gateway`, so a held file looked like an upstream outage to apt and to the operator. A hold now answers `409 Conflict`, as on the `pool/` path and in the other formats. A Remote whose scan policy blocks the download now answers `403 Forbidden` instead of `502` on these paths too, `InRelease` and `Release` included. A Virtual answers 409 when its only member holds the file and still serves it from a later member that has it.
