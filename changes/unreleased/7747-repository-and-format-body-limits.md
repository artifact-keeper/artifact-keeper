---
section: Security
issues: [#7747]
risk: behavior-change
migration: none
affects: [api, npm, gitlfs, bazel, conda_native]
action_required: false
---
- **Repository settings and small package-format requests are now limited to 1 MiB for signed-in callers too (#7747).** Creating and changing repositories, members and settings under `/api/v1/repositories`, and the format requests that carry no artifact (logins, npm dist-tags, Git LFS batch, verify and locks, conda attestations and withdrawals, MCP registry entries, Bazel `source.json`), are now limited to 1 MiB. Five requests have a larger limit because their documents can be larger: the cache-seed manifest and the conda channel allowlist 4 MiB, the two npm audit calls 16 MiB when signed in (compressed or not), and npm unpublish of a single version 64 MiB, since the client sends the whole package document. Artifact uploads of every kind keep `MAX_UPLOAD_SIZE`. A larger request is answered `413`. `CONTROL_BODY_LIMIT_BYTES` raises the default; Git LFS, conda attestations, Bazel `source.json` and the larger limits above are fixed.
