---
section: Fixed
issues: [#7695, #7718]
risk: low
migration: none
affects: [rubygems]
action_required: true
---
- **Hosted RubyGems preserves gemspec metadata and selects the highest release** (#7695, #7718). Pushes retain the required Ruby version, authors, email and licenses in the served quick gemspec. The latest index selects the highest release for each platform and the gem API returns the highest release version, or the newest upload if a gem has prereleases only. Prereleases appear in the prerelease index.

  To restore missing gemspec fields for a gem uploaded before this fix, remove the existing artifact and re-publish its original `.gem` file.
