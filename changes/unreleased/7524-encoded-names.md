---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [generic, alpine, cargo, cocoapods, composer, conda_native, debian, docker, go, hex, npm, pub, rpm, rubygems, swift, terraform, remote, virtual]
action_required: false
---
- **A package name that is still percent-encoded after the request was decoded is now refused on Remote and Virtual repositories** (#7524). Such a name was checked here in its encoded form and decoded again by the upstream, so the two could read different names. The download answers `400` and nothing is fetched. Ordinary requests are unchanged, including `@scope%2fname`, `%2b` for a `+` and Go's `!` escapes. A Debian file name may still contain a literal `%3a`, but not another escape such as `%2B`. An OCI image name, tag or digest is refused as soon as it contains a `%`, so a client that sends `sha256%3A...` has to send `sha256:...`. A hosted image whose name really contains a `%` can be pulled from its own repository, but no longer through a Virtual.

  On every Remote, a path is also refused before the upstream is contacted when it contains a percent-encoded letter, digit, `-`, `.`, `_` or `%`, because none of these needs encoding. `%2F`, `%20`, `%2B` and similar escapes are still sent.

  A `.` or `..` segment in an upstream path is refused as well. It could move an OCI tag listing or a Terraform module download to another path of the upstream. The check on paths relayed to another Artifact Keeper instance now covers every spelling of such a segment, and refuses a `?`, `#` or `\` in the path.
