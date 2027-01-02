---
section: Added
issues: [#5158]
risk: low
migration: online
affects: [go, remote]
action_required: false
---
- **Go remotes using proxy.golang.org can measure package age from the public Go index** (#5158). Choose `upstream_publish_time` to count time since the proxy first cached a version. The gate uses local observations while index coverage is incomplete or stale. Existing `first_seen` policies stay unchanged.
