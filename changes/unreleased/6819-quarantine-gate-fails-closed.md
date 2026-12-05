---
section: Security
issues: [#6819]
---
- **The quarantine download gate now refuses a status it does not recognise** (#6819). It used to block only `quarantined` and `rejected` and let every other value of `quarantine_status` download, relying on the column's CHECK constraint to keep unknown values out. During a rolling upgrade that adds a status, nodes still on the older build would have served those artifacts. Only NULL, `released`, `clean`, `unscanned` and `flagged` now download, and any other value gets a 409. The listing queries for CocoaPods, Terraform, packages and the VS Code gallery, the hold an OCI tag move carries to the old digest, the conda shard rebuild after a scan-policy change and the replication claim for unlisted conda packages follow the same rule, and a completing scan no longer overwrites such a status. This is the same change #5715 made to scan states. It is not reachable on a stock install, where the constraint holds.
