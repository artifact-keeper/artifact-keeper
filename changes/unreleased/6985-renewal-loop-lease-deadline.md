---
section: Fixed
issues: [#6985, #6973]
---
- **A job whose claim or lease cannot be renewed now stops before the lease lapses** (#6985, #6973). The shared renewal loop behind backups, scans, cache seeding, migrations, repository deletes and scheduled jobs stopped a job only when the database said the claim was lost; when renewal kept failing (a replica cut off from PostgreSQL) it retried forever and the job ran on after its lease expired while another replica reclaimed the same work. The loop now stops the job, as it does on ownership loss, once renewal has not succeeded before the lease deadline (the last successful renewal plus the TTL, less one renewal interval); a renewal that hangs is cut off at that deadline too. Transient errors are still retried until then.
