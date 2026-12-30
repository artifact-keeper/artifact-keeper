---
section: Security
issues: [#7243]
risk: low
migration: none
affects: [scanning, quarantine]
action_required: false
---
- **A vulnerability-database rescan can no longer release an artifact's timed quarantine hold** (#7243, GHSA-rj72-8v4h-v48g). Such a rescan runs only the database-backed scanners, so a clean verdict from that partial set could lift an upload or package-age hold before the full scanner set had inspected the artifact. The partial rescan still tightens the hold on findings or a policy violation, but release now waits for a full scan set.
