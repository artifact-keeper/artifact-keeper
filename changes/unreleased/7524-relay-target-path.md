---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [api]
action_required: false
---
- **The remote-instance relay checks the path it really sends** (#7524, GHSA-34wp-89ww-mq7v). `/api/v1/instances/{id}/proxy/*` forwards only `api/` and `health` paths and refuses the remote's own instance registry. The check ran on the caller's text, before the URL parser rewrote it. It now runs again on the parsed target, which must also stay under the URL the remote was registered with. A path that contains an encoded `?` or `#` is refused with 400; a query string is passed on as before.
