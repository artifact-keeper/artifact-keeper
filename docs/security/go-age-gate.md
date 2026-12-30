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
covering the longest configured Go delay plus one day. Larger delays increase
storage and initial catch-up time.

The list, latest and ZIP routes use the same evidence. For an older version
outside the window, the gate requires a successful HEAD request for that
version's ZIP under the public proxy's `/cached-only` endpoint. A listing
alone cannot establish that the ZIP was cached. The index must advance
past the confirmation before the gate can infer age from an absent entry.
A list request probes at most one candidate per remote, preferring the
newest release. A direct ZIP request probes the requested version.

The first request can still return HTTP 451. Retry after the next refresh.
The worker polls every minute when caught up. Pending reviews are reconciled
on requests and during the background review sweep.

If coverage is insufficient or the cursor falls more than ten minutes behind,
the local first observation supplies the fallback clock. A later known
index timestamp still applies. Blocking access to
`index.golang.org` can therefore restore the full local wait. Existing
`first_seen` policies do not change.
