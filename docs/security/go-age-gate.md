# Go module age gate

For a Go remote whose upstream is `https://proxy.golang.org`, send this body
to `PUT /api/v1/repositories/{key}/age-gate` to require one day of age.

```json
{"enabled": true, "min_age_days": 1, "mode": "upstream_publish_time"}
```

The clock starts when the public proxy first cached the version. A commit
can be backdated, so the gate ignores the publisher's `.info` and
`@latest` timestamps. Private proxies continue to use `first_seen`.
Switch to that mode before repointing the remote to another upstream.

## What to expect

With an eligible policy enabled, a background worker reads the
[Go module index](https://proxy.golang.org/) over HTTPS. Requests contain
a time cursor only, with no package names. PostgreSQL stores a shared window
covering the longest eligible online Go delay plus one day. Larger delays
increase storage and initial catch-up time. If the instance or all eligible
remotes are in cache-only mode, polling pauses and the window stays in
place. When the last eligible public Go policy is disabled, switches to
`first_seen`, or sets a zero-day delay,
the worker clears the shared index and cursor together.

The list, latest and ZIP routes use the same evidence. An exact index
match works even on a first ZIP request without a usable `.info` response.
The repository retains that timestamp separately from its local first
observation when the shared window advances.

For an older version without an exact match, the gate can establish age
before the local delay expires with a successful HEAD request for that
version's ZIP under the public proxy's `/cached-only` endpoint. A listing
alone cannot establish that the ZIP was cached. The index must advance
past the confirmation before the gate can infer age from an absent entry.
A list request probes at most one candidate per remote, even if the local
list is filtered to empty and the upstream list is fetched. Each list
prefers the newest release. A direct ZIP request probes the requested
version. Concurrent requests for the same version on one replica share
the probe and wait for its result to be recorded.
Both the ordinary ZIP path and the `cached-only/` path must pass the
remote's upstream filters. Cache-only remotes send no probes. Failed
probes have a one-minute retry delay. For unknown versions, this delay
is local to the process and does not start the age clock.

The first request can still return HTTP 451. Retry after the next refresh.
Replicas share a PostgreSQL lease for the public index. They fetch one
page per second while catching up and poll once a minute when caught up.
If a worker stops during a fetch, another replica can take over after the
lease expires. Requests and the background sweep reconcile pending reviews.

Watch for repeated warnings with `event=go_index_cursor_stalled`. If all
2,000 entries on a full page share a timestamp, more entries may have that
same timestamp. The worker keeps the previous coverage and retries once a
minute. Compare the logged `since` and `timestamp` values across retries.
The worker can resume when the page changes or the rolling window moves
past that timestamp. Do not advance the cursor manually, as skipped entries
could make a new version appear old enough.

If coverage is insufficient or the cursor falls more than ten minutes behind,
the local first observation supplies the fallback clock. A later known
index timestamp still applies. Blocking access to
`index.golang.org` can therefore restore the full local wait. Existing
`first_seen` policies do not change.
