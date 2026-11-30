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

Both fields are optional; `null`, `0` or an omitted field is no limit. A
`PUT` replaces both limits, so a `PUT` that sends only `bytes_per_day` clears
`max_object_bytes`: send both to change one. The change is audited as
`REPOSITORY_UPDATED` with `upstream_limits_change` (both limits before and
after). `GET` on the same path returns the limits plus
`bytes_today` and `resets_at`. The caller needs repository admin, as for
`upstream-mode`. A replica applies a change at once; other replicas within a
minute.

| Field | Effect | Answer |
|---|---|---|
| `max_object_bytes` | Applies to every upstream body, metadata documents included. An upstream response that advertises a larger `Content-Length` is refused before its body is read; a body without one is cut off once it passes the limit. The URL is then refused without contacting the upstream for a minute, so requests waiting on the same fill and repeats take the same answer. | `502` `UPSTREAM_OBJECT_TOO_LARGE`; a streamed download already sending when the limit is passed cannot change its status and ends early instead (the client sees a truncated body) |
| `bytes_per_day` | Once the Remote has read this many bytes from upstream in the current UTC day, a fetch that would contact the upstream is refused before it is sent. | `429` `UPSTREAM_BUDGET_EXCEEDED` with `Retry-After` until the next UTC midnight (OCI: `TOOMANYREQUESTS`) |

Cached content keeps serving under both limits, and a stale cached copy within
the stale-if-error grace is served instead of the refusal. In a virtual
repository a refused member counts as unavailable, so the walk tries the next
member; when no member serves, the virtual answers with the member's refusal
(`429` with `Retry-After`, or the `502`), not the generic `503`. That holds
for downloads, for OCI blob and manifest pulls (on a Remote too), and for the
npm packument, PyPI simple index and JSON API, the first-match metadata walk,
the merged indexes (Helm, CRAN, Hex, Bazel) and the Cargo, Conda and VS Code
walks. On `/v2` the size refusal is in the OCI error envelope with the code
`UPSTREAM_OBJECT_TOO_LARGE`. A refusal does not count against the member's
download breaker.

The budget is shared by all replicas: each adds what it reads to one
`remote_upstream_usage` row per Remote (about every MiB, and when a read
ends) and reads the row back at most every five seconds when it admits a
fetch. It is a ceiling on starting fetches, not a hard byte cap: a fetch under
way when the budget runs out finishes, so the budget can be overshot by the
objects in flight. Bound those with `max_object_bytes`. A revalidation that
could return a body (a conditional `GET`) is refused like a fetch, and the
stale copy is served in its place; bodyless `HEAD` probes are not refused.
Replicas write the row at most four times a second each, one write in flight
per Remote.

Before #6400 the only per-object bound was the cache ceiling (`quota_bytes`
and the proxy-cache cap), which skips the cache write but still streams the
whole object to the client, uncached, on every request.

## Fills after a client disconnects

By default a fill whose client went away keeps reading, so the object is
cached and the next request is a hit. `PROXY_UPSTREAM_FINISH_FILL_ON_DISCONNECT=false`
cancels them instead: a buffered fill runs in its request and ends with it,
and a streamed body whose client stops reading is dropped, which closes the
upstream connection. A streamed fill that another request on the same replica
is following is still finished, so that request is served. A request waiting
on a cancelled buffered fill (or on another replica's fill) fetches the object
itself. Use it where upstream transfer costs more than the
repeated fetches.

It also undoes the #5509 fix for ranged reads. A cold `GET` with a `Range`
that ends before the end of the object (a `206` for a window) used to leave the
cache unfilled, so every such request went upstream again. #5509 made the fill
read on after the window. With this setting off, that fill is cancelled again,
and ranged clients of uncached objects
fetch from upstream on every request.

## Streamed fetch deadline

`PROXY_UPSTREAM_FETCH_DEADLINE_SECS` bounds buffered fetches only; the read
timeout restarts on every chunk, so an upstream that trickles bytes holds a
streamed download as long as its socket stays open.
`PROXY_UPSTREAM_STREAM_DEADLINE_SECS` (default `0`, off) bounds a whole
streamed upstream body, counted from the request to the upstream. A body
still streaming at the deadline is aborted, logged at WARN, and counted as
`reason="stream_deadline"`. The upstream body is read as fast as its client
takes it, so a slow client counts against the deadline as much as a slow
upstream. Set it above your largest download at the slowest client and
upstream speed you accept.
