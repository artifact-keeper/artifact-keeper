---
section: Fixed
issues: [#6367]
---
- **Hosted npm packuments now include `dist.shasum` for newly published versions** (#6367). Hosted npm publishes stored the tarball SHA-256 but not the SHA-1 that npm clients expect as the legacy `dist.shasum`, so yarn 1 wrote `#undefined` into `yarn.lock`. The publish path now computes and stores `checksum_sha1` and the full and abbreviated packuments emit `dist.shasum` when it is known.
