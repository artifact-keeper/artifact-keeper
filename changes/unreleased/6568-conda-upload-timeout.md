---
section: Fixed
issues: [#6568]
---
- **A large conda upload is no longer cut off at the request timeout** (#6568). `PUT /conda/{repo}/{subdir}/{file}` and `POST /conda/{repo}/upload` were not byte-transfer routes, so `GLOBAL_REQUEST_TIMEOUT_SECS` (default 120 s) bounded the time spent sending the body, and a 592 MB `.conda` at 2.3 MB/s failed with 503 halfway. Conda package files (`.conda`, `.tar.bz2`) and the upload route, plain and token-prefixed, are now exempt like OCI blobs and Conan files. They stay bounded by `MAX_UPLOAD_SIZE`, the upload progress deadline and the per-principal upload cap. Repodata, shards and attestations keep the timeout
