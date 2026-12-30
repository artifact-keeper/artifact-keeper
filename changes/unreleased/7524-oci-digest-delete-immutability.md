---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [docker]
action_required: true
---
- **Deleting an image manifest by digest through the Docker/OCI API needs an administrator** (#7524, GHSA-cjr6-mrpw-6qvm). `DELETE /v2/<name>/manifests/<digest>` now follows the rule the REST artifact delete already had: a user who is not an administrator gets `403` with the code `DENIED`, also when the manifest is a platform image of a multi-arch index. Deleting a tag still needs only the repository's `delete` permission and keeps a manifest that a live index references. Cleanup policies, replication and administrators delete as before. An administrator's API token needs the `admin` scope for this and must not be limited to some repositories.

  Upgrade: check cleanup jobs that delete images with an account that is not an administrator. Some tools look up the digest of a tag and delete that, so they are refused even when they are given a tag: `skopeo delete` does this, and so do scripts that read `Docker-Content-Digest` and delete the digest. `oras manifest delete`, `regctl manifest delete` and `crane delete <image>@<digest>` are refused as well. Delete the tag instead (for example `crane delete <image>:<tag>`, `regctl tag delete`, or `DELETE /v2/<name>/manifests/<tag>`), use a cleanup policy, or run the job with an administrator's credential. To remove a manifest that has no tag by its digest, use an administrator's credential or a cleanup policy.
