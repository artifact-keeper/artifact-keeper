---
section: Fixed
issues: [#7234]
risk: low
migration: none
affects: [docker, virtual, remote, storage]
action_required: false
---
- **An OCI layer pulled through a Virtual repository from a Remote member's proxy cache streamed through the backend instead of redirecting to object storage** (#7234). Only instances with `PRESIGNED_DOWNLOADS_ENABLED=true` and a storage backend that signs URLs (S3 with `S3_REDIRECT_DOWNLOADS=true`, GCS, Azure, CloudFront) are affected. A blob `GET` through a Virtual now answers the same `307` to a presigned URL that a direct pull of the Remote member gets when its cache holds a fresh copy, also for a Remote under a nested Virtual. A copy inside a Package Age Policy hold, stored with a `Content-Encoding` or refused by the member's origin policy, a cold cache and `HEAD` keep streaming or answering as before.
