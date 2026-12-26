---
section: Fixed
issues: [#7519]
risk: low
migration: online
affects: [docker, api, web-ui]
action_required: false
---
- **The Docker tag listing counts an image index's real platforms, so a single-arch BuildKit image with attestations is no longer multi-arch** (#7519, artifact-keeper-web#1339). `docker buildx build --platform linux/amd64 --push` with the default attestations pushes an index of the `linux/amd64` manifest plus an `unknown/unknown` attestation manifest, and `group_by=docker_tag` only said `is_index: true`, which the web showed as a multi-arch badge. Migration 497 adds `platform_os`, `platform_arch`, `platform_variant` and `is_attestation` to `oci_manifest_refs`, every index write (push, Remote cache, promotion, migration import, reindex and the startup backfill) records them with the attestation rule the Image inspector already uses (`vnd.docker.reference.type = attestation-manifest` or `unknown/unknown`), and `DockerTagResponse` gains `platform_count`: `1` for an image manifest, the distinct non-attestation platforms for an index. Trade-off: an index recorded before the upgrade reports `platform_count: null` until it is pushed (or cached) again, no existing manifest is re-read.
