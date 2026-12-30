---
section: Security
issues: [#7149]
risk: low
migration: none
affects: [remote, scanning, npm, pypi, cargo, helm, protobuf]
action_required: false
---
- **Files in a second gzip member of a package are scanned and checked for repeats** (#7149). The scan-on-proxy duplicate check, the metadata readers and the scan extractor stopped after the first member of a gzip stream, while npm and pip decode every member, so a `.tgz` or sdist with a second member installed files that were never scanned or checked. The npm, PyPI, Cargo, Helm and protobuf tar readers, the shared tar.gz metadata reader, the duplicate-path walk and the scan extractor now read all members, through the same decompression budgets. Up to 1 MiB of zero padding after the last member is accepted by the duplicate check, as Python's gzip and Node's zlib accept it; any other trailing byte is still refused as tar data past the end (#7147). Single-member archives (all 115 published npm, PyPI, crates.io, pub and CRAN archives checked) read as before.
