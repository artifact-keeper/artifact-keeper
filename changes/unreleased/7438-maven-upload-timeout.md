---
section: Fixed
issues: [#7438]
affects: [maven]
risk: low
---
- **Native Maven uploads can finish past the global request timeout** (#7438). Stalled Maven PUTs return HTTP 408. Uploads above `UPLOAD_MAX_IN_FLIGHT_PER_PRINCIPAL` (default 64) return HTTP 429 with `Retry-After`. The upload size limit is unchanged.
