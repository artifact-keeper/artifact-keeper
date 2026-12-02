---
section: Fixed
issues: [#6633]
---
- **`S3_PRESIGN_EXPIRY_SECS` now sets the lifetime of presigned download URLs, and the startup log says whether redirects are on and why not** (#6633). The setting was parsed and logged as `expiry_secs` but never used: every URL was signed for `PRESIGNED_DOWNLOAD_EXPIRY_SECS` (default 300). It is now a deprecated alias for `PRESIGNED_DOWNLOAD_EXPIRY_SECS`, used only when that is unset, with a startup warning asking you to rename it. The S3 log line no longer prints the unused value. A new startup line reports the effective redirect state and TTL, and warns when only one of `PRESIGNED_DOWNLOADS_ENABLED=true` and the backend switch (`S3_REDIRECT_DOWNLOADS`, `GCS_REDIRECT_DOWNLOADS`, `AZURE_REDIRECT_DOWNLOADS`) is set, since redirects need both. `docs/operations/presigned-downloads.md` and `.env.example` document the two switches together.

  Upgrade note: a deployment that set only `S3_PRESIGN_EXPIRY_SECS` (the old `.env.example` showed `3600`) now signs presigned URLs for that long instead of 300 seconds, for example 3600 seconds. Presigned URLs are bearer URLs that bypass repository authorization until they expire, so check the value before upgrading. To keep 300 seconds, set `PRESIGNED_DOWNLOAD_EXPIRY_SECS=300` or remove `S3_PRESIGN_EXPIRY_SECS`.
