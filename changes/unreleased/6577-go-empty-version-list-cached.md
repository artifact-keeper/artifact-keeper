---
section: Fixed
issues: [#6577]
---
- **A Go Remote caches the empty `@v/list` of a module with no tagged version** (#6577). The proxy cache refuses zero-byte bodies, so the empty list such a module has (`golang.org/x/exp`, `github.com/munnerz/goautoneg` and many more, used through pseudo-versions) was fetched from the upstream on every request, with a WARN each time. An empty `@v/list` is now cached for the usual metadata TTL like a non-empty one. Every other path still refuses an empty body
