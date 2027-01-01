---
section: Added
issues: [#7745]
risk: low
migration: online
affects: [maven]
action_required: false
---
- **Maven shares concurrent checksum calculations for hosted artifacts** (#7745). Requests for the same artifact and algorithm on one backend share a single read. PostgreSQL stores computed SHA-1, MD5 and SHA-512 values for later requests, including those through virtual repositories.
