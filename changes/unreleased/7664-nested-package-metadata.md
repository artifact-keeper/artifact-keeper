---
section: Fixed
issues: [#7664]
risk: behavior-change
migration: none
affects: [api, web-ui]
action_required: false
---
- **Quality checks read the metadata stored by npm and PyPI uploads** (#7664). A package with a description, license, author and homepage could receive a score of 20. For these two formats, `UNKNOWN` and empty objects no longer count as a value. Run the check again to refresh existing scores and findings.
