---
section: Fixed
issues: [#7625]
risk: low
migration: none
affects: [debian, remote]
action_required: false
---
- **A Debian Remote no longer reads, decompresses and parses its cached `Packages` indexes again for every package** (#7625). Each `pool/` request looked the file up in every matching cached index by reading, hashing, decompressing and parsing it, over a CPU-second for a Debian `main` index, and apt paid that for each file it downloads. The parsed table is now kept in memory by the SHA-256 of the index, and a lookup whose index is already parsed takes that digest from the cache sidecar instead of reading the body. An index that changes is parsed afresh, an expired one still decides nothing on the client path, and one that cannot be decoded is not inflated to its cap on every request. The tables are bounded at 600 000 index entries, roughly 140 MiB, and dropped after 6 hours without a lookup. A flat repository's lookup shares the parsed tables, but still reads and hashes its index.
