---
section: Fixed
issues: [#7290, #6968]
---
- **Storage deletes run only within their lease, so a stalled GC pass or repository delete can no longer remove bytes an upload committed meanwhile** (#7290, #6968). An upload of identical content trusts a stored object again once the 15-minute delete lease on it has lapsed. A GC or trash purge delete that started after that (a slow store, a stalled process) could still land and leave a live artifact with no bytes, and so could a repository delete worker that lost its job claim while it stalled: it also dropped or cleared the lease of the worker that resumed the job. Every such delete now checks, right before it starts, that the lease is still its own and has more than a minute left, and is cut off a minute before the lease ends. A key it gives up on is kept, counted in `ak_storage_gc_deletes_skipped_lease_total`, and retried by the candidate sweep with a fresh reference check.
