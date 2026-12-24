---
section: Fixed
issues: [#7320]
risk: behavior-change
migration: none
affects: [npm, maven, cargo, debian, docker, remote, virtual, metrics]
action_required: false
---
- **A corrupt npm, Maven, Cargo or Debian file fetched through a Virtual is no longer kept in the member's cache** (#7320). A Remote member whose upstream served bytes that do not match the digest the member's own metadata publishes (npm `dist.integrity` or `dist.shasum`, a Maven `.sha1` for a release, the Cargo index `cksum`, the SHA256 of a cached Debian `Packages` index) had them cached when the file came through a Virtual, so every client got the corrupt file until an admin invalidated the path. The Virtual now checks each member's file against that member's own digest, as a direct pull of the member does: a file that does not match is served, so the client refuses it, but not cached, and the next request fetches it again. The digest is read only when the file is fetched from the member's upstream, alongside the body, never on a cache hit. For npm it comes from the member's cached packument, or from its upstream when a lockfile install never read the packument. A Maven `-SNAPSHOT` is mutable and stays unchecked, as on a Remote. The other way round, an OCI Remote kept a layer whose bytes do not hash to the digest the pull names, while a Virtual over it did not: the Remote now checks it too, and so does the blob staging of an OCI Remote with scan-on-proxy, so one bad upstream answer no longer pins a `502` on later scans. A layer the upstream sends with HTTP compression (`Content-Encoding`) is checked on the coded bytes it stores: when its digest names the decoded bytes, it is served and not cached, as through a Virtual. `ak_proxy_cache_checksum_mismatch_total` now also counts a streamed body that fails its digest, on a Remote as through a Virtual, and logs a warning on the `security` target with the path, the expected and the observed digest, at most once a minute per Remote with the count of those left out; a content-coded body and a fill the client abandoned are not counted.

  Trade-off: a member whose published digest is wrong for a good file is now fetched from its upstream on every request through the Virtual, as it already was on the Remote.

  Upgrade note: a corrupt file cached before this release, through a Virtual or on an OCI Remote, stays cached until its path is invalidated on the Remote that holds it (`POST /api/v1/repositories/{key}/cache/invalidate`). An OCI blob staged for an inline scan is checked again on its next read and refetched when it does not match
