---
section: Fixed
issues: [#7403]
risk: behavior-change
migration: none
affects: [scanning, api]
action_required: false
---
- **A promoted copy with no scan verdict to carry is no longer refused for good by a `block_unscanned` target** (#7403). A promotion carries the source's scan verdict to the copy when there is one to carry (#5153). When there was none (for example the source was never scanned, its clean verdict was older than the 1-day carry limit, or the carry failed), the copy arrived unscanned, nothing scanned it on arrival, and a target with a `block_unscanned` policy answered 403 on every download. The copy is now scanned in the target the way an upload is, when the target has `scan_on_upload` on, through the single, bulk and approval promote routes. The promote response's `scan_state` gains `scan_queued`, true when that scan was started or queued. Artifacts a migration job imports were not scanned on arrival either, they now are under the same rule, queued behind new uploads (the backfill band) when the durable scan queue is on. Until its scan completes, the copy or import is refused by a `block_unscanned` policy as before. Copies promoted or imported before this release are not scanned by the upgrade, scan them with `POST /api/v1/security/scan`. Contributed by @nicola-preda.
