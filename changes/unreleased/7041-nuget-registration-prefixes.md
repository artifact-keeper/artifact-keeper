---
section: Fixed
issues: [#7041]
affects: [nuget, remote]
---
- **NuGet remotes now rewrite registration links using the most specific upstream base.** (#7041) Registration page and package content links reach their respective proxy routes when the upstream bases overlap.
