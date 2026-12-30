---
section: Security
issues: [#7608]
risk: behavior-change
migration: none
affects: [npm, scanning]
action_required: false
---
- **A hosted npm repository no longer lists versions that only a scan policy refuses (GHSA-cp38-mf24-2h43)** (#7608). The packument, the dist-tags and the single-version route left out versions on hold, but still offered a version whose download a scan policy refuses without a hold, for example after the policy was tightened. Such a version is now left out in the same way, and `latest` moves to the highest stable version that is left. When every version is refused the package answers `404`. The policy decision is the cached one the PyPI index already uses, so a policy change made on another server instance can take up to a minute to show. A virtual repository keeps listing the version and refuses its download, so that a client does not pick another member's version in its place. `npm unpublish` does not remove a version that is left out, and unpublishing the whole package answers `409` while it has one.
