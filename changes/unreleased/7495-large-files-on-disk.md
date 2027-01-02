---
section: Changed
issues: [#7495]
risk: low
migration: none
affects: [remote, scanning]
action_required: false
---
- **A proxied file over 8 MiB is now held on disk instead of in the heap while scan-on-proxy decides on it** (#7495). Every pull through a scanning Remote kept the whole file in the backend's heap, a repeat pull from the cache included, and a first pull held a second copy while the scan workspace was written. The backend now keeps such a file in an unnamed file under `SCAN_WORKSPACE_PATH`, as scans of hosted artifacts already do, and so does the scan worker. These files leave free what the scans running at once may unpack (8 GiB by default), or half of the volume where that is less; a file that does not fit stays in memory as before. On a volume below 16 GiB, such as the Helm chart's default of 2 GiB, scans can therefore have less room than before, and one that cannot unpack an archive has no verdict. Enlarge the volume if scans already come close to filling it.
