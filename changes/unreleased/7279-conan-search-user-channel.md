---
section: Fixed
issues: [#7279]
---
- **Conan search on a hosted repository finds a recipe by its user and channel** (#7279). `conan list "pkg/*@user"` found nothing on a hosted repository, and neither did a version range with a user and channel such as `pkg/[>=1.0]@user/channel`. The pattern now also matches `name/version@user`, as conan_server does, so a user finds the recipes of all its channels. Virtual repositories search their hosted members the same way. A `_` or `%` in a search pattern now matches itself, only `*` is a wildcard
