---
section: Fixed
issues: [#7317]
---
- **Swift `GET /swift/{repo}/identifiers?url=` now finds hosted packages by the repository URLs their publish declared** (#7317). A publish stores the SE-0292 `metadata` part, including `repositoryURLs`, under the release's `swift_metadata` key, but the lookup read a top-level `repository_url` key that no publish path writes, so it always answered `{"identifiers": []}`. SwiftPM's `--replace-scm-with-registry` (and Xcode's `-packageDependencySCMToRegistryTransformation`) therefore could not map a URL dependency such as `https://github.com/Alamofire/Alamofire.git` onto a package hosted in Artifact Keeper and fell back to cloning from git. The lookup now reads `swift_metadata.repositoryURLs` (the old top-level key is still honoured) and compares URLs ignoring scheme, user info, letter case, a trailing slash and a `.git` suffix, so `git@github.com:owner/repo.git` and `https://github.com/owner/repo` match.
