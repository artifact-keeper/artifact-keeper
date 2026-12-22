# External download decisions

Artifact Keeper can ask an operator-controlled HTTP service whether a caller
may consume an artifact. Use this for vulnerability or end-of-life policies,
user exceptions, or group rules resolved by that service. It is disabled by
default. Existing quarantine and scan-policy refusals always take precedence.

The endpoint is on the hot download path: a cache miss waits synchronously for
its answer before response headers or bytes are released. Size and provision it
for pull traffic, keep its latency low, and monitor failures. Each backend
replica has its own configuration and decision cache. Configuration changes
require a restart.

## Configuration

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `AK_DOWNLOAD_DECISION_URL` | unset | Endpoint; unset, empty, or whitespace disables the hook. HTTPS is required except for HTTP on a literal loopback address or `localhost`. Credentials and fragments are rejected. Redirects are never followed. |
| `AK_DOWNLOAD_DECISION_TIMEOUT_MS` | `2000` | One decision budget per request, including metadata lookup and HTTP response bodies, integer `50..=30000`. |
| `AK_DOWNLOAD_DECISION_FAILURE_MODE` | `closed` | `open` allows a download on failure; `closed` refuses it with 403. |
| `AK_DOWNLOAD_DECISION_SECRET` | unset | Shared HMAC-SHA256 signing secret; never logged. Supports `AK_DOWNLOAD_DECISION_SECRET_FILE`. Blank means unset. |
| `AK_DOWNLOAD_DECISION_CACHE_TTL_SECONDS` | `60` | Default answer lifetime, integer `0..=86400`; `0` disables caching even if an answer requests a TTL. |
| `AK_DOWNLOAD_DECISION_REPOSITORIES` | unset | Comma-separated repository keys, trimmed; no nonempty keys means all repositories. Matching uses the owning repository, including a virtual repository's members. |

Blank values use the defaults, including when the hook is disabled. Invalid
nonblank configuration fails startup. The effective configuration is logged
once. Only the endpoint scheme, host and port are logged; its path, query and
the signing secret are omitted. The client uses the shared outbound proxy and
custom CA configuration. An explicitly configured loopback endpoint connects
directly, with redirects disabled.

## Request

The service receives a `POST` with `Content-Type: application/json`:

```json
{
  "repository": "npm-remote",
  "repository_type": "remote",
  "format": "npm",
  "artifact_id": "00000000-0000-4000-8000-000000000001",
  "path": "lodash/-/lodash-4.17.21.tgz",
  "package": "lodash",
  "version": "4.17.21",
  "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "user": { "id": "00000000-0000-4000-8000-000000000002", "username": "alice" },
  "client_ip": "203.0.113.7",
  "correlation_id": "example-correlation"
}
```

Repository key, repository type, format, and path are always supplied. For
ordinary artifacts, `artifact_id`, package name, version, and checksum come
from the stored artifact row. Unknown package and version are JSON `null`;
paths are never parsed to invent coordinates. Proxy-cache objects use their
catalog UUID when present, otherwise `artifact_id` is `null`. Their package and
version are `null` because that catalog does not store them; the checksum is
supplied when known. New upstream fills, including refills after mutable-entry
revalidation, send `sha256: null` rather than the previous catalog checksum.
A caller-pinned SHA-256 digest (for example an OCI digest reference) may be
supplied instead. This also applies to buffered fills even if the catalog has
already been updated by the time the endpoint is called.

`user` is `null` for anonymous access. Authenticated identity is captured from
the request's authentication scope, including OCI authentication performed
inside its handler. Background tasks have no implicit user.
`client_ip` and `correlation_id` are nullable. Client IP is best effort and the
endpoint **must not treat it as authorization-grade identity**. The request
User-Agent is omitted because it is not available at the shared gate.

## Response and failures

Return a successful HTTP status and one JSON object:

```json
{ "decision": "allow" }
```

```json
{
  "decision": "deny",
  "reason": "CVE-2026-0001 (critical): request an exception at https://policy.example.com/x",
  "ttl_seconds": 300
}
```

`decision` must be exactly `allow` or `deny`. An optional `reason` is displayed
to the downloader on a denial: `403`, prefixed with
`Artifact download blocked by external decision:`. It is stripped of control
characters and limited to 1024 Unicode characters. Do not put secrets or other
sensitive information in reasons, since anonymous clients may see them.
OCI `/v2` refusals use the distribution error envelope
`{"errors":[{"code":"DENIED","message":"..."}]}`, including fail-closed
refusals. Other downloads retain their REST error shape.

`ttl_seconds` is an optional nonnegative integer, capped at 86400 seconds.
Zero makes that answer immediately expire. If omitted, the configured default
applies. The response body is limited to 16 KiB.

Timeouts, connection errors, non-2xx statuses (including redirects), oversized
bodies, invalid JSON, unknown decisions, and invalid field types use the
configured failure mode. Failures are never cached. Fail-closed errors have a
recognizable external-decision message and return 403. Fail-open bypasses only
the external decision; existing quarantine and scan checks still apply.

All external gates in one HTTP request share a single deadline, started at the
first external gate and equal to `AK_DOWNLOAD_DECISION_TIMEOUT_MS`. Pending
proxy decisions and multirow artifact decisions share this budget. Once it
expires, remaining decisions use the failure mode without contacting the
endpoint; a response with many sources cannot wait one full timeout per source.

## Signing

When a secret is configured, every request carries:

```text
X-ArtifactKeeper-Signature: t=<unix_seconds>,v1=<hex_hmac_sha256>
```

This is the same scheme as webhook signing. Compute HMAC-SHA256 with the shared
secret over the ASCII timestamp, a literal `.`, then the exact raw JSON body
bytes. Compare signatures in constant time and reject timestamps outside an
appropriate replay window (for example, five minutes). Verify before parsing
or reserializing the body. Signing authenticates requests; HTTPS protects their
contents and the endpoint's answer.

## Caching and observability

The bounded cache holds up to 10000 answers per replica and separates callers
by authenticated user UUID (or anonymous) and client IP. Every key includes the
content checksum. Ordinary artifacts retain their UUID; proxy objects retain
their owning repository and canonical cache path. OCI blob keys retain the
full image path and digest, so two images sharing a layer can get different
answers. Catalog UUIDs in payloads are metadata and do not alias these keys.
Metadata is read before looking up an answer, so an in-place content change
cannot reuse the old answer. Unknown checksums bypass both cache reads and
writes, including fresh fills without a pinned SHA-256.

Each answer expires at its own TTL, measured from insertion; reading does not
extend it. Concurrent identical misses with a known checksum share one HTTP
call. A policy change can take effect only after any cached answer expires;
set the default TTL to zero when every download must call the endpoint.

Prometheus exposes `ak_download_decisions_total{outcome}` with outcomes `allow`,
`deny`, `error_open`, `error_closed`, and `cache_hit`, and
`ak_download_decision_duration_seconds` for endpoint latency. Denials log at
`info`; endpoint failures log at `warn` without endpoint URLs or secrets.
Denials also emit the existing `PERMISSION_DENIED` audit action, with
`details.source` equal to `external_download_decision` and the sanitized reason.

## Download coverage

Ordinary artifact downloads run the external check after quarantine and scan
policy through `enforce_download_gate`, `enforce_download_gate_rows`,
`enforce_download_gate_for_row`, or `enforce_scan_policy_gate`. The latter also
covers `proxy_helpers::local_lookup_artifact` after its in-process hold check.
Multirow downloads finish all existing checks before making external calls.

Proxy reads register their actual repository and canonical cache path. A shared
HTTP response boundary evaluates successful reads only after format-specific
scanning has completed, before releasing the response. This includes buffered
and streaming cache hits; revalidated, kept, cache-only, and stale-if-error
copies; single-flight followers and new upstream fills; cached HEAD responses;
and presigned redirects through `fresh_cache_redirect`, `cache_scan_gate`,
`cache_scan_gate_for_redirect`, and the virtual-member redirect helpers.
The raw committed-cache reader used for row repair, Debian distribution
metadata cache reads, and stored OCI blob GET/HEAD responses and redirects
(including local virtual members) are covered too. OCI blobs use their own
catalog UUID and digest in the payload, with null package and version.
Hosted blob HEAD skips the external check for callers who may push, preserving
the blob-existence probes used by a push. GET and read-only HEAD remain gated.

MCP version evaluation distinguishes external refusals from scan-policy holds
and preserves the endpoint reason. Exact and latest version reads (including virtual repositories) and bundle downloads
return 403 for an external denial, including a denial of the owning server
version or one of its backing packages. Batched metadata listings retain their existing
listing gates and do not call the hook.

A response assembled from several remote reads conservatively requires every
registered source to be allowed, including successful speculative virtual-member
probes and metadata reads. A failed final response skips pending proxy decisions,
so quarantine and scan refusals retain their status and take precedence.
Proxy download statistics are held in the request scope and recorded only
after its external decisions allow the successful response. Denied downloads
and HEAD probes do not increment them.

An issued presigned storage URL remains usable until its own expiry: the
endpoint cannot revoke a URL already issued by the storage service. Generated
listings with no artifact read, direct upstream control-plane passthroughs,
and bytes downloaded directly from storage without contacting Artifact Keeper
are outside this hook. Proxy reads outside an HTTP request scope (including
background synchronization) do not collect pending decisions. Direct calls to
the artifact gate still decide, with a null user outside authentication scope.
