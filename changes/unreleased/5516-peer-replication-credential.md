---
section: Added
issues: [#5516]
---
- **Added a peer-bound replication credential for the receiving side of a peer link** (#5516). Administrators can mint a `replicate` token on a receiver for one registered peer and an explicit repository allow-list limited to repositories assigned to that peer for push or mirror replication. The credential is owned by a dedicated per-peer service principal and is only honored on authenticated replication-marked receive paths; peer deletion revokes its tokens immediately. Administrator tokens remain a deprecated fallback during migration.
