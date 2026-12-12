---
section: Fixed
issues: [#6789]
---
- **Sync re-queue and redirect follow-ups from #6725/#6727** (#6789). The sync-policy re-queue statements (steps 7 and 8) are now named constants covered by the re-queue-state test, and every re-queue refreshes `created_at` so a delete re-queued after a newer push of the same path is not blocked from re-drive by the old queue time. A 3xx on a chunked-upload PATCH or session-complete PUT now reports the named peer redirect, and the redirect tests cover 307 and the chunked-init branch.
