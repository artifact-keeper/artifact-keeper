---
section: Fixed
issues: [#7233]
risk: behavior-change
migration: online
affects: [scanning, database]
action_required: false
---
- **A repository score recalculation no longer reads the whole `scan_findings` table, and scan results a newer scan replaced are now deleted after a retention period** (#7233). Every recalculation counted the repository's open findings through `scan_findings_effective`, whose acknowledgement join PostgreSQL evaluated over every finding before joining to the repository's latest scans, so each one read all of `scan_findings` (11 to 43 seconds on a 2M-row table, back to back under CI push load, until PostgreSQL ran out of memory). A count for one repository or artifact now restricts `scan_findings` to that scope's latest scans, so it reads only their findings through the existing index. Nothing deleted old scans, so the table grew with every scan. A new hourly job deletes a scan result, with its findings, once a newer complete scan of the same artifact and scan type has replaced it and it is older than `SCAN_RESULT_RETENTION_DAYS` (default 365; 0 keeps everything). Queued and running scans, `external` submissions and every scan the download gate or the counts still read are kept. An artifact's CVE timeline loses detections found only in scans past the period. Migrations 485 and 486 add two indexes, built concurrently, so these deletes do not scan `scan_results` and `cve_history` once per deleted scan. See `docs/operations/scan-result-retention.md`.
