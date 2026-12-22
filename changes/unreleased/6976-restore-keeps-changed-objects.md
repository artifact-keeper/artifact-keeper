---
section: Fixed
issues: [#6976]
risk: low
migration: none
affects: [storage]
action_required: false
---
- **A restore no longer overwrites stored artifacts that were redeployed since the backup, so they keep downloading** (#6976). A restore never replaces an existing `artifacts` row, but it wrote every archived object back to storage unconditionally. An artifact redeployed at the same path after the backup (Maven, Cargo and other path-keyed formats) kept its newer row while its bytes went back to the backup's version, the restore reported `completed`, and every download of it answered 502 `STORED_OBJECT_INTEGRITY`. Before writing an object, the restore now compares the live rows that read it from that storage location with the archive's own rows for it: when a live row's checksum is not what the archive recorded for that artifact, the object is left as it is, is not counted in `artifacts_restored`, and one entry in `errors` names the kept artifacts, so the restore ends `partial`. Objects whose rows are unchanged are still rewritten, which repairs lost or damaged bytes, and objects with no live row are restored as before.
