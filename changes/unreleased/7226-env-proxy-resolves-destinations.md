---
section: Added
issues: [#7226, #6747]
risk: low
migration: none
affects: [remote, webhooks, sso, scanning]
action_required: false
---
- **A backend with no DNS for external names can fetch through a forward proxy that resolves them, with `AK_ENV_PROXY_RESOLVES_DESTINATIONS=true`** (#7226, #6747). Since #5459 a destination sent through `HTTP_PROXY`/`HTTPS_PROXY` is resolved by the backend first and refused when it does not resolve, so behind a Squid in a network without external DNS every Remote fetch answered 503 with `egress proxy request refused by SSRF egress policy` (`reason="unresolved"`). With the new setting a name the backend's resolver answers without an address (NXDOMAIN, SERVFAIL) goes to the proxy instead, on every client that uses the environment proxy (Remote and other upstream fetches, webhooks, SSO, internal services such as the scanner adapter), for new connections, redirect hops and plain-HTTP Remote requests alike. Still refused: IP literals in refused ranges, the blocked names (`localhost`, cloud metadata names), a lookup that times out, and, when they do not resolve locally, single-label names and names under private suffixes (`.internal`, `.local`, `.svc`, `.corp` and others, see `docs/air-gapped.md`). A name that resolves locally is still checked against its addresses, and `NO_PROXY` destinations still connect directly under the connect-time check. The default is off and nothing changes without it.
  Trade-off: with the setting on, the proxy alone decides where a name the backend cannot resolve goes, and a name whose DNS an attacker controls can be made to fail locally, so the proxy's destination policy must refuse loopback, link-local, cloud metadata and internal ranges (a default Squid does not). The backend logs a startup warning to that effect while the setting is on. Contributed by @nicola-preda.
