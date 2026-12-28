---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [rpm, conda_native]
action_required: true
---
- **Native RPM uploads and Conda attestation uploads now respect `promotion_only`** (#7524, GHSA-qchq-8492-m8vr). A repository flagged `promotion_only` takes content through promotion only, which the REST and chunked uploads already enforced. `PUT /rpm/{repo}/packages/...`, `PUT /rpm/{repo}/...` (repositories with a repodata depth) and `POST /rpm/{repo}/upload` now answer `409 Conflict` there, for administrators too, and so does a Conda attestation `PUT`. Promotion into such a repository works as before and carries Conda attestations along with the package.

  Upgrade: a job that uploads RPMs or Conda attestations directly to a `promotion_only` repository must upload to the staging repository and promote. To find RPMs that arrived without promotion, compare the repository's packages with its promotion history.
