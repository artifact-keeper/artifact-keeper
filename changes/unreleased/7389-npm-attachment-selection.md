---
section: Fixed
issues: [#7389]
risk: behavior-change
migration: none
affects: [npm]
action_required: false
---
- **A scoped `npm publish` with more than one attachment stores the package tarball** (#7389). The publish route looked the tarball up under the name without its scope, which npm does not send, and then took whichever attachment sorted first. With `npm publish --provenance` that is the `.sigstore` bundle, so the publish failed with `400 Invalid base64 data`, or the bundle was stored and served as the package. The tarball is now matched by name, `@scope/pkg-1.0.0.tgz` first and `pkg-1.0.0.tgz` second. Other attachments are ignored, as they already were for unscoped packages.

  A publish that has no attachment under either name now answers 400. Before, any single attachment was accepted, whatever it was called. The npm CLI sends the expected name; a script or tool that builds the publish body itself may have to start using it. Scoped versions published earlier with more than one attachment may hold the wrong file and need to be checked.
