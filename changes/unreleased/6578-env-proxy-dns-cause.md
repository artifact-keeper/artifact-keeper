---
section: Fixed
issues: [#6578]
---
- **One lost DNS answer no longer turns a request through the environment proxy into a 503, and the refusal says why the name did not resolve** (#6578). A destination sent through `HTTP_PROXY`/`HTTPS_PROXY` is resolved first and refused when it does not resolve (#5459). The lookup had a 5 s budget, the same as glibc's wait before it retries a query, so one dropped UDP answer refused the request at the moment the resolver sent its retry. The budget is now 6 s, which leaves room for that retry and stays under the 10 s default upstream connect timeout. The refusal still fails closed. Its WARN (`refusing to send a disallowed destination through the environment proxy`, and `blocking redirect to disallowed address` for a proxied redirect hop) now carries a `cause` field: `lookup timed out`, `resolver error: <error>` or `no addresses`. The `reason` label and the metrics are unchanged, and nothing new is returned to clients. Contributed by @nicola-preda.
