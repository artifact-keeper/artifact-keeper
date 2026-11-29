# Upstream limits of a Remote repository

A Remote (proxy) repository fetches what it does not hold from its upstream.
Any client that can read the Remote can make it fetch, so on a metered or
rate-limited upstream link an operator needs to see and bound that transfer.
These controls are all off by default; with none set a Remote behaves as in
1.12 (#6400).

## What a Remote reads: `ak_proxy_upstream_bytes_total`

`ak_proxy_upstream_bytes_total{repository}` counts every byte a Remote reads
from its upstream, where the bytes come off the connection: streamed
downloads, buffered metadata reads, and the fills that run on after their
client went away (the detached buffered fills and the streaming drains of
`PROXY_UPSTREAM_MAX_DETACHED_FILLS`). Requests a Remote does not count are the
bodyless ones (HEAD probes, `304` revalidations) and the OCI token exchange.

```promql
# Upstream transfer per Remote, MiB/s.
sum by (repository) (rate(ak_proxy_upstream_bytes_total[5m])) / 1048576
```

`ak_proxy_upstream_refusals_total{repository,reason}` counts the fetches the
limits below refused or cut off.

## Per-Remote limits

```bash
curl -X PUT "$AK/api/v1/repositories/npm-remote/upstream-limits" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"max_object_bytes": 2147483648, "bytes_per_day": 536870912000}'
```

Both fields are optional; `null`, `0` or an omitted field is no limit, and a
`PUT` replaces both. `GET` on the same path returns the limits plus
`bytes_today` and `resets_at`. The caller needs repository admin, as for
`upstream-mode`. A replica applies a change at once; other replicas within a
minute.

| Field | Effect | Answer |
|---|---|---|
| `max_object_bytes` | An upstream response that advertises a larger `Content-Length` is refused before its body is read; a body without one is cut off once it passes the limit. | `502` `UPSTREAM_OBJECT_TOO_LARGE` (a cut-off stream ends early after its headers) |
| `bytes_per_day` | Once the Remote has read this many bytes from upstream in the current UTC day, a fetch that would contact the upstream is refused before it is sent. | `429` `UPSTREAM_BUDGET_EXCEEDED` with `Retry-After` until the next UTC midnight (OCI: `TOOMANYREQUESTS`) |

Cached content keeps serving under both limits, and a stale cached copy within
the stale-if-error grace is served instead of the refusal. In a virtual
repository a refused member counts as unavailable, so the walk tries the next
member.

The budget is shared by all replicas: each adds what it reads to one
`remote_upstream_usage` row per Remote (about every MiB, and when a read
ends) and reads the row back at most every five seconds when it admits a
fetch. It is a ceiling on starting fetches, not a hard byte cap: a fetch under
way when the budget runs out finishes, so the budget can be overshot by the
objects in flight. Bound those with `max_object_bytes`. Conditional
revalidations of cached entries are not refused, so fresh-enough content
stays fresh.

Before #6400 the only per-object bound was the cache ceiling (`quota_bytes`
and the proxy-cache cap), which skips the cache write but still streams the
whole object to the client, uncached, on every request.

## Fills after a client disconnects

By default a fill whose client went away keeps reading, so the object is
cached and the next request is a hit. `PROXY_UPSTREAM_FINISH_FILL_ON_DISCONNECT=false`
cancels them instead: a buffered fill runs in its request and ends with it,
and a streamed body whose client stops reading is dropped, which closes the
upstream connection. A request that was waiting on a cancelled fill then
fetches the object itself. Use it where upstream transfer costs more than the
repeated fetches.

## Streamed fetch deadline

`PROXY_UPSTREAM_FETCH_DEADLINE_SECS` bounds buffered fetches only; the read
timeout restarts on every chunk, so an upstream that trickles bytes holds a
streamed download as long as its socket stays open.
`PROXY_UPSTREAM_STREAM_DEADLINE_SECS` (default `0`, off) bounds a whole
streamed upstream body, counted from the request to the upstream. A body
still streaming at the deadline is aborted, logged at WARN, and counted as
`reason="stream_deadline"`. Set it above your largest download at the slowest
upstream speed you accept.
