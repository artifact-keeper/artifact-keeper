---
section: Fixed
issues: [#7680]
risk: low
migration: none
affects: [scanning, remote, npm, pypi, nuget, rubygems, cargo]
action_required: false
---
- **SBOMs include a package's declared license when the scanner reports none** (#7680). npm, PyPI, NuGet and Cargo packages use declarations from stored metadata or the matching package archive during a proxy scan. Existing scanner licenses and unrelated dependencies are preserved. Alternatives in a license list stay grouped so choosing one still requires the other declarations. Previously cached packages need a fresh scan to populate missing declarations. For RubyGems, the fallback uses license fields available to the parser. Reading the standard plural `licenses` field from a gem archive also requires #7723.
