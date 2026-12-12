---
section: Fixed
issues: [#7051]
affects: [maven, metrics]
---
- **Internal Maven checksum reads no longer count as proxy cache lookups.** (#7051) A cached artifact request reports the artifact lookup outcome while still returning the SHA-1 header when the checksum is available.
