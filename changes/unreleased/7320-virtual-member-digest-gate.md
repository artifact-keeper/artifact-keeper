---
section: Fixed
issues: [#7320]
risk: behavior-change
migration: none
affects: [npm, maven, cargo, debian, remote, virtual, metrics]
action_required: false
---
- **A corrupt npm, Maven, Cargo or Debian file fetched through a Virtual is no longer kept in the member's cache** (#7320). A Remote member whose upstream served bytes that do not match the digest the member's own metadata publishes (npm `dist.integrity` or `dist.shasum`, a Maven `.sha1` for a release, the Cargo index `cksum`, the SHA256 of a cached Debian `Packages` index) had them cached when the file came through a Virtual, so every client got the corrupt file until an admin invalidated the path. The Virtual now checks each member's file against that member's own digest, as a direct pull of the member does: a file that does not match is served, so the client refuses it, but not cached, and the next request fetches it again. The digest is read only when the file is fetched from the member's upstream, alongside the body, never on a cache hit. A mismatch on any proxied file now counts on `ak_proxy_cache_checksum_mismatch_total` for the member and logs a warning. A Maven `-SNAPSHOT` is mutable and stays unchecked, as on a Remote.

  Upgrade note: a corrupt file cached through a Virtual before this release stays cached until its path is invalidated on the member (`POST /api/v1/repositories/{key}/cache/invalidate`)
