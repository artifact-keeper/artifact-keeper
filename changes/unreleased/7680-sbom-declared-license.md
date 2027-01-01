---
section: Fixed
issues: [#7680]
risk: low
migration: none
affects: [scanning, remote, npm, pypi, nuget, rubygems, cargo]
action_required: false
---
- **SBOMs include a package's declared license when the scanner reports none** (#7680). npm, PyPI, NuGet, RubyGems and Cargo packages use declarations from stored metadata or the matching package archive during a proxy scan. Existing scanner licenses and unrelated dependencies are preserved. Previously cached packages need a fresh scan to populate missing declarations.
