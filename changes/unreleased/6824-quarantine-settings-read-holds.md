---
section: Changed
issues: [#6824]
---
- **The Package Age Policy now holds when a repository's quarantine settings cannot be read** (#6824). When that read failed, the repository was treated as having no setting of its own and the result was cached for 30 seconds; the hold is now applied with the global duration, the failure is not cached, and an upload whose repository type cannot be read gets the hold too. Quarantine status is now one typed value in the backend, an unrecognised status still blocks downloads as in #6842, and a CI ratchet (`scripts/ci/check-fail-open.py`) stops new fail-open patterns in the download gate.
