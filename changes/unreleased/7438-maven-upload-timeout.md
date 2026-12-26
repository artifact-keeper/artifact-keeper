---
section: Fixed
issues: [#7438]
affects: [maven]
---
- **Native Maven uploads can finish past the global request timeout** (#7438). Maven PUTs now use the upload progress deadline and per-principal concurrency limit. The upload size limit is unchanged.
