---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [remote]
action_required: false
---
- **Blocking an MCP server while its remote repository syncs is no longer undone by the sync** (#7524, GHSA-qv7r-j2m2-c5gp). With `mcp_auto_approve_namespaces` set, a sync that had read the server as pending could approve it right after an administrator blocked it. A sync now changes a decision only while the entry still has the status it may replace. A blocked server version whose upstream document changes also stays blocked instead of returning to review; the change is still recorded and audited.
