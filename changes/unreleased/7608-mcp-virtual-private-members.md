---
section: Security
issues: [#7608]
risk: behavior-change
migration: none
affects: [mcp, virtual]
action_required: false
---
- **An MCP registry no longer shows what a private member of a mapped Virtual repository holds** (#7608, GHSA-x8m8-xf9j-gr58). When `mcp_package_repos` maps a package type to a Virtual, a package is looked up in every member, but only read access to the Virtual itself was checked. A signed-in user could learn from `POST /validate`, or a publisher from a publish, whether a private member holds a given name and version, its repository key and the digest. Now every member has to be readable as well: `public` and `internal` members need no grant, `private` ones need `read`. Otherwise a publish is refused with the same `422 mcp_package_not_found` whether the package exists or not, and `/validate` reports the packages as `unchecked`.

  A publisher who cannot read every member of the mapped Virtual can no longer publish through it, also for a package in a member they can read. Grant them `read` on the member, or map a repository they can read completely. Server versions that are already published are not changed; review those whose packages were pinned through such a Virtual.
