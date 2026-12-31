---
section: Added
issues: [#6365]
risk: none
migration: none
affects: [npm, virtual]
action_required: false
---
- **`npm deprecate` answered 400 on hosted npm repositories** (#6365). It failed with `400 Missing '_attachments' in payload`, because npm PUTs the packument back without a tarball and the publish route wanted one on every PUT. An attachment-less PUT is now a metadata update when every version it names is published in the repository: the version's `deprecated` message is stored and served in the full and abbreviated packument, also through a Virtual, and `npm deprecate <pkg>@<ver> ""` clears it. It needs the same rights as a publish, and the message is capped at 1 KiB. Only `deprecated` is applied, the rest of a published version's metadata stays as published, and a PUT naming a version that isn't published still answers 400. Through a Virtual the write goes to its deployment target and versions held by other members are skipped. Only a `deprecated` value that differs from the stored one is checked, so values other versions already carry never block a deprecation, and the last write wins, the body's `_rev` is not compared. A deprecation is not queued to push replication peers: a peer keeps serving the version without the message until it is set there too. Contributed by @nicola-preda.
