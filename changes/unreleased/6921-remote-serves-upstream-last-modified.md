---
section: Fixed
issues: [#6921]
risk: low
migration: none
affects: [remote]
action_required: false
---
- **Remote (proxy) repositories serve the upstream's `Last-Modified` next to the `ETag`** (#6921). The streaming download path forwarded the upstream `ETag` but had no field for the modification date, so a file came back without `Last-Modified` on a fresh fetch and on a cache hit, although the cache sidecar stored the value. A client that versions a file by its modification date (a service that refreshes a database over HTTP, a cache validator) saw a file with no version. `StreamingFetchResult` now carries the date, filled from the upstream response and from the sidecar, and the response builder sets the header; a stored value that is no valid header value is dropped instead of failing the download.
