---
section: Fixed
issues: [#7660]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **The package catalog no longer shows a prerelease as the latest version when a release exists** (#7660). Publishing 1.0.0 and then 1.0.0-rc.1 made the release candidate "Latest", and so did 2.0.0-beta.1 next to 1.10.0, so the install command on the package page installed a prerelease. A release now ranks above every prerelease of the package, in the "Latest Version" and in the version list, and a package with only prereleases still shows its newest one. What counts as a prerelease follows the format where it defines that (npm, Cargo, PyPI, NuGet, Helm, Go and other SemVer formats), and otherwise words such as `alpha`, `beta`, `rc` and `SNAPSHOT`. Debian and RPM revisions such as `1.0-1` are still newer than `1.0`. The npm `latest` dist-tag is not read, so a tag pinned to an older release line can still differ from the catalog. Curation rules are unchanged. A package that already shows a prerelease is corrected the next time a release is published or a version is deleted.
