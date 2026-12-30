---
section: Fixed
issues: [#7389]
risk: behavior-change
migration: none
affects: [npm]
action_required: false
---
- **A scoped npm publish with more than one attachment now stores the tarball, not whichever attachment sorts first** (#7389). npm clients key the tarball by the full package name (`@scope/name-1.0.0.tgz`), but a hosted publish looked it up by the unscoped file name and fell back to the first attachment when that missed. With a `.sigstore` provenance bundle in the document, the bundle was stored and served as the package, or the publish failed with `400 Invalid base64 data`, which is the answer to expect for `npm publish --provenance`. The tarball is now matched by name only, by the full name first and then the unscoped file name, and a publish in which neither is present answers `400`.

  A publish is also refused with `400` when its tarball does not match the `dist.integrity` or `dist.shasum` sent with it. A document that sends no digest is accepted as before. The provenance bundle itself is not stored yet (#7402).

  Versions published before this fix are not repaired. If a scoped version was published with an extra attachment, check that its tarball download is a gzip file, and publish a new version if it is not.
