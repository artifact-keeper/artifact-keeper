---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **A WASM plugin that answers `/ext` requests can no longer set cookies or other headers for the whole site** (#7524, GHSA-9h28-8gq4-r644). Every header a plugin returned was passed on, and `/ext` is served from the same origin as the web UI, so a plugin could replace a signed-in user's session cookie or have a shared cache store a response from a private repository. Behaviour change: only headers that describe the response are passed on (`Content-*`, `ETag`, `Last-Modified`, `Vary`, `Accept-Ranges`, `Allow`, `Retry-After` and the plugin's own `X-` headers). `Cache-Control` is always `private`, also when the plugin sends none, and keeps the plugin's `max-age`, and `Location` only when it stays in the same repository. If your plugin relies on another header, such as `Link` or `WWW-Authenticate`, clients no longer receive it.
