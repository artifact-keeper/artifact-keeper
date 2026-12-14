---
section: Security
issues: [#0000]
risk: behavior-change
migration: none
affects: [pypi, quarantine, scanning]
action_required: false
---
- **PyPI indexes no longer list distributions that are held in quarantine or rejected** (#0000, GHSA-jgxc-xr3r-4jch). The package index and JSON API still showed such files and their metadata although downloading them was refused; they are now left out, so installers resolve among the files that can be downloaded.
