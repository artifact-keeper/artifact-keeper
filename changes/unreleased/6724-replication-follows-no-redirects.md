---
section: Fixed
issues: [#6724]
---
- **A peer that redirects a replication request no longer gets a push counted as delivered with nothing uploaded** (#6724). The sync worker's HTTP client followed redirects. On a 301, 302 or 303, the HTTP client turns the PUT into a GET without the body, and if the redirect target answered that GET with 2xx the task was marked `completed`. The replica then silently lacked the artifact. Replication requests (pushes, OCI blob and manifest pushes, chunked upload sessions and deletes) now follow no redirects. A 3xx from the peer fails the task with `Peer endpoint redirects (HTTP <status>, Location: <url>); configure the peer's final URL`, charged as one attempt. Register each peer with the URL it finally serves on. Heartbeat probes, which are GETs, still follow redirects.
