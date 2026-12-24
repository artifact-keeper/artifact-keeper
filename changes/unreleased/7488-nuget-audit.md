---
section: Added
issues: [#7488]
risk: behavior-change
migration: none
affects: [nuget, remote]
action_required: false
---
- **NuGet remote repositories now proxy same-origin vulnerability data** (#7488). Configure a remote V3 feed as an explicit NuGet audit source to check locked dependencies with the client's existing warning policy.
