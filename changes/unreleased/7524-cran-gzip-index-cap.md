---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [cran, remote]
action_required: false
---
- **A Remote CRAN repository limits the size of an upstream `PACKAGES.gz` after decompression** (#7524, GHSA-g97x-7wv2-cq2v). An upstream that serves only the gzipped index had its compressed size checked and its decompressed size not, so a small response could use a large amount of memory. The decompressed index now has the 128 MiB limit that the plain `PACKAGES` already had. An index over it answers `502`, or the locally held packages if there are any. When an upstream serves only the gzipped index and all decompression slots for reads are busy (4 by default, `MAX_CONCURRENT_REGISTRY_EXTRACTIONS`), the answer is `503`, or again the locally held packages. Decompressing and parsing CRAN indexes also no longer block other requests.
