---
section: Fixed
issues: [#7490]
risk: behavior-change
migration: none
affects: [remote, virtual]
action_required: false
---
- **Honor an upstream's `Retry-After` after HTTP 429** (#7490). The proxy pauses new requests to that upstream across artifact paths, while keeping cached copies and other virtual members usable and never reporting a false miss.
