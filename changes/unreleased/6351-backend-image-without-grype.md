---
section: Changed
issues: [#6351, #5971, #4548]
risk: breaking
migration: none
affects: [scanning, quarantine, helm-chart]
action_required: true
---
- **`artifact-keeper-backend:<tag>` no longer ships grype or its vulnerability database, `artifact-keeper-backend:<tag>-scanner` does** (#6351, #5971, #4548). grype and its seeded database of about 3 GB were in the image only so the API process could scan in process. `docker/Dockerfile.backend` now has a `runtime` target without them and a `scanner` target (the last stage, so a build without `--target` still has grype) that adds both. Docker Publish builds the two on one builder, publishes the scanner variant with the `-scanner` suffix on every tag (`1.14.0-scanner`, `1.14-scanner`, `latest-scanner`, `dev-scanner`, `sha-<sha>-scanner`) on ghcr.io and Docker Hub, signs and attests it, and runs the Trivy gate on both.

  Upgrade note: on the plain tag a backend that scans in process (a single instance, a chart without a scan worker) has no grype, so every scan that needs it fails closed, and with `block_on_fail` every upload is quarantined. Move those to the `-scanner` tag before upgrading. The Helm chart does that from chart 1.9.58 (artifact-keeper-iac#459): the pod that scans runs `<tag>-scanner`, the scan worker when `scanWorker.enabled`, otherwise the backend, and an install that pins `backend.image.tag` by digest also sets `backend.image.scannerTag` (such as `1.14.0-scanner@sha256:...`). `docker-compose.yml` moves to `-scanner` once this release has published `latest-scanner`, until then a compose install on `latest` runs the plain tag. `scripts/install.sh` with a pinned `AK_VERSION` now downloads that release's compose file, so a pin to a release before the split keeps the tags it has. A fleet with the scan queue on runs the API pods on the plain tag with `SCAN_WORKER_ENABLED=false` and the scan workers on `-scanner`. The Alpine and `-fips` images are not split yet.
