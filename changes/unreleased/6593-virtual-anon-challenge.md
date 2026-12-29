---
section: Fixed
issues: [#6593, #6494]
risk: behavior-change
migration: none
affects: [virtual, maven, go, api]
action_required: false
---
- **A public virtual repository whose members are all private now challenges an anonymous request with 401 instead of answering 404** (#6593, part of #6494, artifact-keeper#6506). Maven and Gradle send configured credentials only after a `401` with `WWW-Authenticate: Basic`, so the `404 Virtual repository has no accessible members` made them report the artifact as missing. For a package client the challenge is the one a private repository already answers, on the format routes and on the generic `/api/v1/repositories/{key}/download/...` and `/artifacts/...` routes. The file tree (`/api/v1/tree`) of such a virtual answers 401 as well. A signed-in caller without a read grant on any member still gets the 404, and a virtual with at least one public member serves anonymous callers as before. A browser (a request with `Sec-Fetch-*` headers) gets the challenge without `Basic`, so no native login dialog, while the JDK default `Accept` used by Maven wagon, Ivy and sbt still gets `Basic`. A Go client treats a `401` from a `GOPROXY` entry as fatal where a `404` fell through to the next entry, so a Go module proxy chain that lists such a virtual before a public proxy stops at it: list the public proxy first, or sign in. Checksum database requests (`sumdb/...`) on such a virtual are still passed through to the public checksum database for an anonymous caller. Contributed by @nicola-preda.
