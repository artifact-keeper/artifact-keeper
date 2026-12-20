---
section: Fixed
issues: [#6650]
risk: low
migration: none
affects: [debian, remote]
action_required: false
---
- **A pool download from a Remote Debian repository no longer reads every cached `Packages` sidecar from storage first** (#6650). Before serving a `.deb`, the checksum lookup read the `__cache_meta__.json` of each cached `Packages` index of the file's component and architecture from storage. With apt fetching indexes by hash those indexes are almost always expired, so the lookup found nothing and spent one storage round trip per index on every download: eight for an Ubuntu `main/amd64` package, close to a second per package on S3 storage. It now reads the sidecars through the in-process metadata LRU, as the main proxy read path does.
