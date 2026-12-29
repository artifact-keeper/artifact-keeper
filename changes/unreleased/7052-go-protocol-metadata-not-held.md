---
section: Fixed
issues: [#7052, #7237]
risk: low
migration: none
affects: [go, remote, quarantine]
action_required: false
---
- **A Go Remote no longer hides a document under the Package Age Policy hold behind a 404** (#7052). The Go handler reported the hold's 409 as `Version ... not found` or `module not found`, and `go` reads a 404 as "this proxy does not have the module" and moves on to the next `GOPROXY` entry. A Remote now answers the 409 itself. When a Virtual repository looks up module metadata, a held member still counts as unavailable, so the client gets a 503 when no other member serves. The listings themselves (`.info`, `@v/list`, `@latest`) are no longer held (#7237), so `@latest` can name a version whose `.zip` is still held: `go get m@latest` then gets the 409, not an older version, and fails closed.
