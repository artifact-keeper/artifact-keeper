---
section: Changed
issues: [#7524]
risk: behavior-change
migration: none
affects: [scanning, quarantine]
action_required: true
---
- **`block_unscanned` also refuses a hosted package whose archive the scan could not fully unpack** (#7524, GHSA-66xj-rrf9-ww99). Part of such a package was never scanned, but its scan counted as completed, so the policy served it. Promotion rules with a maximum severity refuse it too, even where `block_unscanned` is off. The policy result gives the reason as `archive_unread`; the refused download shows the general policy message. Generic repositories are exempt, because they hold files that were never packages; the scan there only says that the archive was not fully read. `.jar`, `.war` and `.ear` files are not affected, because the scanners open those themselves.

  Upgrade note: a very large private archive, over 2 GiB unpacked or with more than 200,000 entries, that downloads today can be refused once it is scanned again. The upgrade itself refuses nothing, because existing scan results are kept; a new upload, a requested rescan, or the daily rescan (`SCAN_RESCAN_MAX_PER_DAY`, off by default) applies the rule. For archives over 2 GiB unpacked, set `MAX_SCAN_EXTRACTED_BYTES` to a larger plain byte count (`8589934592` is 8 GiB) on every instance that runs scans, make sure the scan volume has room for that size times `MAX_CONCURRENT_SCAN_EXTRACTIONS` (4 by default), and restart. If a package is already refused, then rescan it as an administrator: `POST /api/v1/security/scan` with `{"artifact_id": "...", "bypass_dedup": true}`. The entry limit cannot be changed. For an archive that still cannot be read, including a password-protected one, the alternative is to turn `block_unscanned` off in every policy that covers its repository, including a global one, which stops refusing all other unscanned packages there too.
