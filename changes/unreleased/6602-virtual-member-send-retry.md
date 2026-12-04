---
section: Fixed
issues: [#6602, #5504]
---
- **A Virtual no longer answers `503` for a path no member has because one member's upstream dropped a connection once** (#6602). Since #5504 a member that could not answer turns a walk that nothing serves into a retryable `503`, which is right for a member that is down. Under burst load an upstream can close a pooled keep-alive connection just as a request is put on it, and that single `error sending request` made an ordinary miss (sbt's `ivys/ivy.xml` probes, for example) answer `503`. An upstream GET or HEAD that fails before any response, on connect or on send, is now sent once more before the member counts as unavailable. Timeouts and SSRF refusals are not retried, and a member that fails both attempts still answers `503`.

  The final failure is logged as `upstream send failed` at `warn` with its error type (`connect`, `request`), the redacted URL and the full cause chain, so a reset, an idle close, a TLS failure and a refused connect can be told apart.
