---
section: Fixed
issues: [#7651]
risk: behavior-change
migration: none
affects: [docker]
action_required: true
---
- **The lifecycle tag pattern policies now match the tag of a container image** (#7651). `tag_pattern_keep` and `tag_pattern_delete` compared the pattern only with the artifact name, which is `image:tag` for an image. An anchored pattern such as `^release-`, the default the web UI fills in, never matched a tag, so the "keep" policy deleted every tag including the releases, and "delete" with `^snapshot-` deleted nothing. In container repositories (Docker, Podman, Buildx, ORAS, WASM OCI and Helm OCI) the pattern is now matched against the tag as well as `image:tag`. "Keep" spares an artifact if either matches, so no existing "keep" policy deletes more than before. "Delete" selects an artifact if either matches, with two exceptions that protect patterns written for the full name: a pattern containing `:` or `/` is still matched against `image:tag` only, and a pattern with a negation such as `(?!` or `[^` must match both. **Check stored `tag_pattern_delete` policies with a preview after the upgrade**: an anchored pattern that matched nothing before, such as `^snapshot-`, now deletes the tags it names, in every image of the repository. Manifests stored by digest have no tag and are matched by name as before, and other formats are unchanged.
