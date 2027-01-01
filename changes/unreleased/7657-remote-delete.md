---
section: Fixed
issues: [#7657]
risk: behavior-change
migration: none
affects: [api, remote, docker, npm]
action_required: false
---
- **Deleting a cached file in a remote repository now says what to do instead of answering "not found" or a false success** (#7657). Deleting a cached npm tarball answered 404, and deleting a cached Docker tag answered 200 or 202 although the cached copy stayed. Both are now refused and nothing changes: the REST delete answers 400 and names cache invalidation, and `DELETE /v2/<name>/manifests/<reference>` answers 405. Removing a cached copy still needs repository admin.

  `POST /api/v1/repositories/{key}/cache/invalidate` on the manifest path of a Docker tag now also removes the tag from the grouped view. The next pull fetches it from upstream again, so that pull fails while the upstream is not reachable.
