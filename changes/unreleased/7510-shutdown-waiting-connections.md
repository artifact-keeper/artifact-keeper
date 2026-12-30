---
section: Fixed
issues: [#7510]
risk: low
migration: none
affects: [api]
action_required: false
---
- **A stop no longer waits for connections that have not sent a complete request, which could hold it for `HTTP_HEADER_READ_TIMEOUT_SECS` or end it in a SIGKILL** (#7510). After SIGTERM the backend closed idle keep-alive connections at once but kept a connection on which the client had sent nothing, or only part of a request head, until its header-read timeout ran out: up to 10 s by default, and with a raised timeout past the grace period, so the process was killed (exit code 137) before it paused running migrations and handed over its scheduler leases. Such connections are ordinary (a reverse proxy connecting ahead of the next request, a browser's spare connection, a port check). On a stop the HTTP and metrics listeners now close an HTTP/1 connection with no request in flight at once, and give one holding part of a request head 1 s to complete it. Requests in flight and responses still being written finish. HTTP/2 connections keep hyper's GOAWAY handshake. With `HTTP_HEADER_READ_TIMEOUT_SECS=0` a half-sent head held the stop for good, that is fixed too. Contributed by @nicola-preda.
