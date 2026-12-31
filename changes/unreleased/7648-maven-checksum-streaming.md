---
section: Fixed
issues: [#7648]
risk: low
migration: none
affects: [maven]
action_required: false
---
- **Maven checksum requests no longer load whole hosted artifacts into memory** (#7648). Direct requests and virtual repositories reuse stored SHA-1 and MD5 values. When a digest is missing or a client requests SHA-512, the backend hashes the artifact one chunk at a time.
