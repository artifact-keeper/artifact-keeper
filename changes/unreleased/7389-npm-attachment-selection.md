---
section: Fixed
issues: [#7389]
risk: low
migration: none
affects: [npm]
action_required: false
---
- **A scoped `npm publish` with more than one attachment stores the package tarball** (#7389). The publish route looked the tarball up under the name without its scope, which npm does not send, and then took whichever attachment sorted first. With `npm publish --provenance` that is the `.sigstore` bundle, so the publish failed with `400 Invalid base64 data`, or the bundle was stored and served as the package. The tarball is now matched by name, `@scope/pkg-1.0.0.tgz` first and `pkg-1.0.0.tgz` second. An attachment under another name is still accepted when the publish has one version and no other attachment besides a `.sigstore` bundle. Anything less clear answers 400. The bundle itself is not stored.

  A scoped version published earlier with more than one attachment may hold the wrong file. If the downloaded `.tgz` is not a gzip archive, publish the package under a new version.
