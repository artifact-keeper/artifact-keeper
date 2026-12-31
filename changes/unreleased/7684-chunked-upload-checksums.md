---
section: Fixed
issues: [#7684]
risk: low
migration: none
affects: [web-ui, api]
action_required: false
---
- **Files uploaded in chunks are found by their SHA-1 and MD5** (#7684). The chunked upload API, which the web UI uses for files of 100 MB or more, stored neither. A new file was missing from a checksum search by SHA-1 or MD5, and a replaced file was found under the checksums of the file before it. Both are now computed while the chunks are read for the SHA-256, without a second read. Files uploaded in chunks before the upgrade keep the missing or old values until they are uploaded again.
