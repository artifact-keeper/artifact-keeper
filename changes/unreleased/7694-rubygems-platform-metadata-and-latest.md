---
section: Fixed
issues: [#7694, #7695, #7718]
risk: low
migration: none
affects: [rubygems]
action_required: true
---
- **Hosted RubyGems serves the correct platform variants, gemspec metadata and latest releases** (#7694, #7695, #7718). The indexes advertise each variant's platform, and quick gemspec requests resolve the exact variant. Pushes retain the required Ruby version, authors, email and licenses in the served quick gemspec. The latest index selects the highest release for each platform and the gem API returns the highest release version. Prereleases appear in the prerelease index.

  To restore missing gemspec fields for a gem uploaded before this fix, remove the existing artifact and re-publish its original `.gem` file.
