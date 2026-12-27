---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [docker, scanning]
action_required: false
---
- **An OCI blob mount respects the source repository's scan policy** (#7524, GHSA-gxwv-xhf5-j9vw). `POST /v2/<name>/blobs/uploads/?mount=<digest>&from=<source>` is declined when a pull of the blob from the source would be refused for its scan verdict. The registry then opens an ordinary upload, as it does for every mount it cannot satisfy. Mounts of other blobs are unchanged.
