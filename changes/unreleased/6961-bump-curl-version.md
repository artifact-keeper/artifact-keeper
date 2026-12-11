---
section: Security
issues: [#6961]
risk: none
migration: none
affects: []
action_required: false
---
- **Bumped the source-built curl pin to 8.24.0 in backend and OpenSCAP images** (#6961). The `CURL_VERSION`/`CURL_SHA256` pins in `docker/Dockerfile.backend` and `docker/Dockerfile.openscap` now track curl 8.24.0 so the curl advisory watch no longer reports the 8.23.0 release as affected.
