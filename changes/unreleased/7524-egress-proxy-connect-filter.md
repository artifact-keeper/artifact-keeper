---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [remote]
action_required: true
---
- **A repository's own egress proxy is held to the outbound address policy on every connection, not only when it is saved** (#7524, GHSA-q845-2qjf-4f5m). The addresses a repository's `explicit` proxy name resolves to are now checked each time the backend connects: private addresses stay allowed, loopback, link-local and cloud metadata addresses are refused.

  Upgrade note: an `explicit` proxy whose name resolves only to loopback, for example a sidecar reached as `localhost`, stops working. Give it a private address, or use the environment proxy (`HTTP_PROXY`), which may still listen on loopback.
