---
section: Security
issues: [#7452]
risk: low
migration: none
affects: [cargo]
action_required: false
---
- **A refused duplicate Cargo publish no longer replaces the stored crate** (#7452, GHSA-2mmv-j8j3-cg5p). When two publishes of the same crate version overlapped, the one that lost was refused, but it had already written its `.crate` over the object the winning version points at, so the version could serve bytes that did not match its index checksum. A Cargo publish now holds a per-crate-version lock from its duplicate check through the storage write to the database commit: an overlapping publish waits, sees the published version and gets 409 without writing. npm publishes have worked this way since #5399. A crate version in the trash is handled under the same lock: it comes back only with its original bytes (other bytes get 409), its trash entry is removed in the same transaction as the publish, and a publish that fails never removes the stored file a trashed version still names.
