---
section: Fixed
issues: [#6970]
risk: low
migration: none
affects: [docker, storage]
action_required: false
---
- **With blob GC on, a push could reuse a layer the GC was about to delete, and the image was broken once it did** (#6970). Only instances with `BLOB_GC_ENABLED=true` are affected. `HEAD` on a blob marked for the sweep answered `200`, so the client skipped the upload, the sweep then deleted the blob and the manifest that needed it was still accepted, leaving a `GET` of the layer at `404 BLOB_UNKNOWN`. A marked blob now answers `404` to `HEAD`, so the client uploads it again, which clears the mark. A cross-repository or same-repository mount also re-checks the source blob under its row lock and falls back to an upload session when the blob is marked or the sweep has just claimed it, instead of racing the sweep. A transient failure in the startup `manifest_blob_refs` backfill no longer keeps blob GC off until a restart: each GC tick retries the backfill while the readiness gate is closed. Upgrade note: keep blob GC off while any replica that doesn't write `manifest_blob_refs` on push (releases before 1.2.1) is running, see `docs/operations/storage-gc.md`.
