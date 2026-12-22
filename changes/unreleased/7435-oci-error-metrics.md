---
section: Added
issues: [#7435]
risk: low
migration: none
affects: [docker, metrics]
action_required: false
---
- **Prometheus now counts OCI error responses by method, route and registry error code** (#7435). Use `ak_oci_error_responses_total` to alert on missing layer reads (`GET` with `BLOB_UNKNOWN`) while excluding routine `HEAD` probes before a push. See the [storage GC alert example](docs/operations/storage-gc.md#alert-on-missing-oci-layers).
