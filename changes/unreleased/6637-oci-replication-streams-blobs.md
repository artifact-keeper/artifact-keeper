---
section: Fixed
issues: [#6637]
---
- **OCI peer replication streams each blob instead of holding it in memory, on the sender and on the receiver** (#6637). The sender read every blob of an image with `get` and copied it into a request body, so replicating a 1 GiB layer peaked at about 2 GiB of resident memory on the hub. The receiver staged the body to disk while hashing it, then read the whole file back for a single `put`, peaking at about the layer size. A multi-GB layer could OOM-kill either backend under a memory limit. The sender now streams the blob from storage into the request body, and the receiver writes the staged, digest-checked file to storage in 256 KiB chunks with `put_file`, as a native `docker push` does. Digest verification and the `max_upload_size_bytes` limit on the receiver are unchanged. A storage read that fails part-way through a blob is reported as a storage read error for that digest.
