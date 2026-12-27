---
section: Fixed
issues: [#7437]
risk: behavior-change
migration: none
affects: [docker, remote]
action_required: false
---
- **An OCI Remote pull now answers an upstream rate limit with `429` and a refused blob with `502 DENIED`, never `404 BLOB_UNKNOWN`** (#7437). A blob, manifest or tag list request the upstream answered with `429` came back as the generic `503 UNAVAILABLE` with this server's own `Retry-After`, so Docker, containerd and Podman retried long before the upstream's limit reset. It is now `429 TOOMANYREQUESTS` with the upstream's `Retry-After` (seconds or an HTTP date, capped at one hour), on blob GET and HEAD, manifest GET and HEAD and the tag list. A blob request the upstream refused while the Remote sent its credentials answered `404 BLOB_UNKNOWN`, as if the layer did not exist. It is now `502 DENIED`, as the manifest already was (#4453, #4518). A refusal from a redirect target on another origin (a CDN or object store), which never got the credentials, stays a miss. An upstream `5xx`, timeout or transport failure stays `503 UNAVAILABLE`, an upstream `404` and an anonymous refusal stay a miss, and an expired cached tag is still served while the upstream fails. A Virtual over such a member keeps answering the retryable `503 UNAVAILABLE`. Contributed by @nicola-preda.
  Behaviour change: a pull through a throttled OCI Remote now answers `429` instead of `503`, a blob the upstream refuses with the Remote's credentials `502 DENIED` instead of `404 BLOB_UNKNOWN`, and a tag list whose upstream token service refuses the Remote's credentials `502 DENIED` instead of `502 UNKNOWN`. Docker, containerd and Podman retry a `429` like a `503`.
