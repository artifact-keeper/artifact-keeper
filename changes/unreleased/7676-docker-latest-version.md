---
section: Fixed
issues: [#7676]
risk: behavior-change
migration: none
affects: [docker]
action_required: false
---
- **"Latest Version" of a container package is now its highest version tag, not a tag that starts with a letter** (#7676). Tags were compared as text, so `sha-abc` or `r7` stood above `2.1.0` even on an older image, and the package showed the size of that image. A tag that looks like a version now always wins over one that does not: an optional `v` and one to four numbers, such as `1`, `v2.1` or `2.1.0-alpine`. Dates such as `20240101`, commit hashes of digits only, `latest` and `sha-abc` are not versions. The highest number wins, whichever was pushed last, and a prerelease such as `3.0.0-rc1` does not replace a release. An image without any version tag shows the tag pushed last. In a remote repository pulling a tag is not a push, so there the order of the pulls does not matter. The version list uses the same order. A package that already shows the wrong tag is corrected when its next version tag is pushed or pulled, or when the shown tag is deleted.
