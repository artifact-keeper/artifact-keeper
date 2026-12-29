---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [replication]
action_required: false
---
- **A replication task is always sent to the peer it was queued for** (#7524, GHSA-vwrg-7gvv-75f5). When another connected peer had reported holding chunks of the artifact, the sync worker sent the push or delete to that peer instead, and could mark it completed while its own peer never received it. Chunk reports still rank download sources in `GET /api/v1/peers/{id}/chunks/{artifact_id}/scored-peers`. A delete that went to the wrong peer before this upgrade is not sent again; delete the artifact on that peer.
