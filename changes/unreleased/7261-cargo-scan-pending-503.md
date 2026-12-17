---
section: Fixed
issues: [#7261]
affects: [cargo]
---
- **The Cargo download route answers a retryable `scan_pending` with `503` and `Retry-After` instead of `423`** (#7261). Under `fail_closed`, a crate whose inline scan was still queued or running when the request stopped waiting (including a pull turned away because the repository already had its maximum number of pulls waiting on scans) was refused `423 scan_pending`. Cargo treats `423` as fatal, so a `cargo fetch` failed although a retry would have joined the scan or found its verdict. The route now converts that refusal as the npm tarball routes do (#5273); refusals no retry resolves stay `423`, and a Virtual walk still sees the `423`.
