---
section: Fixed
issues: [#7707]
risk: low
migration: none
affects: [scanning, quarantine]
action_required: false
---
- **The reason a scan policy gives for refusing an artifact counts each finding once, not once per scanner** (#7707). Two scanners that reported the same two CVEs gave "4 findings at or above high severity". A CVE in the same component and version is now one finding, as it already was when an artifact is promoted. Which artifacts are refused does not change. A reason that is already stored keeps its old number until the artifact is evaluated again.
