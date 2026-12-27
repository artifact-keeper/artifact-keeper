---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [replication]
action_required: false
---
- **Deleting an artifact while it is being pushed to a replication peer now removes it from the peer** (#7524, GHSA-9g46-wvmj-99hq). The delete could reach the peer before the push did. Both tasks then ended completed and the peer kept an artifact that is gone here. A delete now waits for a push of the same artifact that is still being sent, and a push that lands on a deleted artifact queues the delete again. A restore that comes right after a delete no longer has its push cancelled, and deleting a sync policy can no longer leave one of its subscriptions behind as a manual one. A copy that stayed on a peer before this upgrade is not removed; delete it on that peer.
