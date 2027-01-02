---
section: Fixed
issues: [#7700]
risk: low
migration: none
affects: [api, web-ui]
action_required: false
---
- **Package pages use the visible version's stored declarations** (#7700). Hosted packages show available authors, licenses, homepages and dependencies without re-uploading. New NuGet pushes retain license expressions and project URLs, and new Cargo pushes retain authors and homepages. Fields discarded by older uploads cannot be reconstructed from their catalog rows.
