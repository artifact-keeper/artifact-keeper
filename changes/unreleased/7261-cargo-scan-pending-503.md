---
section: Fixed
issues: [#7261]
affects: [cargo]
risk: behavior-change
---
- **The Cargo download route answers a retryable `scan_pending` with `503` and `Retry-After` instead of `423`** (#7261). Under `fail_closed`, a crate whose inline scan was still queued or running when the request stopped waiting (including a pull turned away because the repository already had its maximum number of pulls waiting on scans) was refused `423 scan_pending`. Cargo treats `423` as fatal, so a `cargo fetch` failed although a retry would have joined the scan or found its verdict. The route now converts that refusal as the npm tarball routes do (#5273); refusals no retry resolves stay `423`. A Virtual pull gets the same `503`: the walk still ends on the member's `423` and does not fall through, and the conversion happens on its result. A client that is another Artifact Keeper instance, with a Remote pointing here, now counts these responses as upstream failures in its circuit breaker, where a `423` counted as a success.
