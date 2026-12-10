---
section: Security
issues: [#0000]
---
- **Promotion and approval requests honour an API token's repository list** (#0000, GHSA-v5vh-rj82-h9p9). A repository-restricted API token can now promote, reject an artifact, request an approval or set a release-target link (also through `PATCH /api/v1/repositories/{key}`) only between repositories it names. A repository outside the token's list answers like a key that does not exist, and a refused promotion no longer names a linked release repository the caller cannot read. Setting `release_repository_key` through `PATCH` now also requires that the caller can see the release repository. Rejecting an approval now applies the same tenant check as approving one, so a reviewer with no access to either repository gets 404. Approve, reject, promotion-rule changes and the unfiltered approval and rule listings were already closed to repository-restricted tokens; they now check the token's list directly as well.
