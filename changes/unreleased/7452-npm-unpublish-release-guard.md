---
section: Security
issues: [#7452]
risk: behavior-change
migration: none
affects: [npm]
action_required: true
---
- **`npm unpublish` of a released version now follows the release-immutability policy (#7452, GHSA-cqqm-742r-xx65).** The REST artifact delete refuses a non-administrator's delete of a released artifact with `409`, but `npm unpublish` against a hosted npm repository did not apply that check, so a user with delete permission could remove a released version. It now gets the same `409` "Cannot delete an immutable/released artifact" and the version stays published; nothing is removed when any version the request names is a release. Administrators can still unpublish, as they can still delete through the REST API. Yarn, pnpm and Bower repositories served by the npm handler behave the same way. Action: unpublishing a released npm version now requires an administrator, as the REST delete already does.
