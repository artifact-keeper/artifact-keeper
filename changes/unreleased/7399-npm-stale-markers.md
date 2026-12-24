---
section: Fixed
issues: [#7399]
---
- **An npm packument served under the stale-if-error grace is marked stale** (#7399). With the upstream down and the cached packument past its TTL, an npm Remote served it with `200` but without the `Warning: 110` and `X-AK-Stale-Since` headers `docs/proxy-cache-freshness.md` documents, because the buffered packument fetch dropped the marker. The packument, the version document and the dist-tags listing now carry both, on a Remote and on a Virtual merge with a stale member (the oldest member instant), and so do yarn, pnpm and bower repositories. A packument computed into the npm packument cache from a stale body keeps the marker on its hits and is fresh there for at most 30 s, so the marker clears within about 30 s of the upstream answering. The shared Redis entries move to a new `v4` namespace and are recomputed once after the upgrade. Contributed by @nicola-preda.
