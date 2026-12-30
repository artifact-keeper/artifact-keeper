---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [docker, remote, virtual]
action_required: false
---
- **Curation rules on an image name also cover pulls by digest** (#7524, GHSA-7vf3-p4qg-c9fv). On a Remote or Virtual OCI repository with curation enabled, a cached manifest is no longer served by digest under another image name when every image it is cached under is blocked; the upstream is asked for the requested name instead. A layer or config blob is refused with `403` when the requested image is blocked, or when every cached image that holds the blob is blocked. Content shared with an allowed image stays available, also for a hosted image pulled by digest through a Virtual after its tag moved. If the manifest of an allowed cached image could not be stored, for example because the storage quota or the disk is full, a layer it shares with a blocked image is refused until that manifest is cached. On Docker Hub, a rule on `nginx` or on `library/nginx` now covers both spellings. Repositories without curation keep serving cached digests under any name, also while the upstream is unavailable, and hosted repositories are unchanged.
