---
section: Fixed
issues: [#7509]
risk: low
migration: none
affects: [api]
action_required: false
---
- **Idle HTTP/1 keep-alive connections now stay open for `HTTP_KEEP_ALIVE_TIMEOUT_SECS` (default 75 s) instead of closing after the 10 s header-read timeout** (#7509). Reverse proxies that pool upstream connections longer than 10 s (ingress-nginx uses 60 s) could send a `POST` or unbuffered `PUT` just as the backend closed the socket, losing the request with a 502. Header reads are still bounded by `HTTP_HEADER_READ_TIMEOUT_SECS` from the first byte of the request head. The keep-alive time starts when the last response has been written out, so a client that reads slowly still gets all of it.
