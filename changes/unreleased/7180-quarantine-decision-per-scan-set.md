---
section: Security
issues: [#7180]
risk: low
migration: none
affects: [scanning, quarantine]
action_required: false
---
- **The quarantine status after a scan no longer depends on the order the scanners report in** (#7180, GHSA-rj72-8v4h-v48g). When several scanners scanned one artifact, a clean result reported first could release an upload hold before a later scanner's findings were counted, leaving the artifact downloadable; the decision is now taken once on the findings of every scanner in the set.
