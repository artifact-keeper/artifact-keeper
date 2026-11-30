---
section: Fixed
issues: [#6593]
---
- **A public virtual repository whose members are all private now challenges an anonymous request with 401 instead of answering 404** (#6593). Maven and Gradle send configured credentials only after a `401` with `WWW-Authenticate: Basic`, so the `404 Virtual repository has no accessible members` made them report the artifact as missing. The challenge is the one a private repository already answers. A signed-in caller without a read grant on any member still gets the 404, and a virtual with at least one public member serves anonymous callers as before. Browsers get the challenge without `Basic`, so no native login dialog. A Go client treats a `401` from a `GOPROXY` entry as fatal where a `404` fell through to the next entry, so a Go module proxy chain that lists such a virtual before a public proxy stops at it: list the public proxy first, or sign in
