---
section: Fixed
issues: [#7443]
---
- **Refreshing a tag pulled through an OCI Remote no longer rewrites its unchanged manifest** (#7443). Each refetch of an expired tag stored the manifest again under `oci-manifests/<digest>`, a key named after its own bytes, so a versioned bucket kept one more noncurrent version per refresh until the store refused the key and the pull fell back to fetching from upstream every time. The write is now skipped when the key already holds the manifest, the same `content_already_stored` check uploads use, so a backend in Artifactory migration path mode still writes it. Reported by @phihos. Contributed by @nicola-preda.
