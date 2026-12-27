---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [npm, cargo, docker, maven, nuget, vscode, mcp, virtual, remote]
action_required: false
---
- **Virtual repositories apply the curation rules of each Remote member for npm, Cargo, OCI, Maven, NuGet and VS Code** (#7524, GHSA-hm87-38mh-69vr). A package that a Remote member's own rules block is no longer served from that member through a virtual repository. Another member that allows it still serves it; when every member blocks it, the download is refused with the same `curation_blocked` answer the Remote gives, and when the remaining members do not have it the answer is `404`. On npm and Cargo a member's age gate is asked before its rules, so a version it finds too young stays withheld from the whole virtual repository; a member that blocks the package does not offer an older version in its place. Maven checksums and signatures follow the file they describe. The npm packument and the Cargo sparse index of the virtual repository leave out the versions a member blocks, and are computed per request while a Remote member has curation enabled, so a rule change shows at once. An MCP server version pinned to an npm, NuGet or Cargo package from such a member is held while the member's rules block that package, and served again when the rule is removed. Maven, NuGet and VS Code listings are unchanged, as on the Remote itself. Virtual repositories without a curated member are unchanged.
