---
section: Fixed
issues: [#7483]
risk: low
migration: none
affects: [nuget, remote]
action_required: false
---
- **NuGet remote repositories resolve SemVer 2 prereleases from NuGet.org** (#7483). When an upstream advertises both legacy and 3.6.0 registration resources, the proxy now prefers 3.6.0 and decodes compressed indexes and pages before rewriting links. Feeds with only older resources retain their existing behavior. Search results that link to one of the upstream's other registration resources are rewritten to the proxy as well.
