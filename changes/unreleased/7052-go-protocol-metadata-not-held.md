---
section: Fixed
issues: [#7052]
risk: low
migration: none
affects: [go, remote, quarantine]
action_required: false
---
- **A Go Remote no longer hides module metadata behind a quarantine 404** (#7052). `proxy.golang.org` sends no `Last-Modified` on `.info`, `@v/list` and `@latest`, so the Package Age Policy started the hold at the first fetch, and the Go handler reported that 409 as `Version ... not found` / `module not found`, while the `.mod` of the same version (which carries `Last-Modified`) was already served. Those protocol documents are now version listings for Go repositories only, so a newly cached copy gets no hold; `.mod` and `.zip` stay under the hold. A quarantine 409 is passed through as a 409 instead of being folded into the route's 404, because `go` treats only 404 and 410 as "this proxy does not have the module". A protocol document already cached under a hold keeps it until the window passes or an admin releases it.
