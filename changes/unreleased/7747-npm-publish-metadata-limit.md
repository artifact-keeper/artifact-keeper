---
section: Security
issues: [#7747]
risk: behavior-change
migration: none
affects: [npm, bazel]
action_required: false
---
- **npm publish metadata is now limited to 4 MiB, apart from the tarball (#7747).** The `versions` and `dist-tags` of one `npm publish` are now limited to 4 MiB together and a larger document is answered `413`; the tarball keeps `MAX_UPLOAD_SIZE`. npm publish, unpublish, audit and dist-tag requests and Bazel `source.json` uploads also use less memory, because only the parts the server needs are parsed.
