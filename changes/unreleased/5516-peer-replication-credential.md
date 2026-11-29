---
section: Added
issues: [#5516]
---
- **Added a peer-bound replication credential for the receiving side of a peer link** (#5516). Administrators can mint a `replicate` token scoped to one registered peer and an explicit repository allow-list, so replication no longer requires storing an administrator token on the sending instance; administrator tokens remain a deprecated fallback and peer deletion revokes the bound tokens.
