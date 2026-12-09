---
section: Added
issues: [#6953]
risk: none
migration: none
affects: []
action_required: false
---
- **Every release now publishes per-entry upgrade-risk metadata as `.github/release-notes/<version>.changes.json`** (#6953). CHANGELOG fragments carry four fields, `risk` (`none`, `low`, `behavior-change`, `breaking`), `migration` (`none`, `online`, `one-way`), `affects` (package format and feature keys) and `action_required`, required for Changed, Removed, Security and Deprecated entries and checked in CI. The release prep writes them, with each entry's section, lead sentence and issues, to a JSON file beside the curated release notes, which the website's "Should I Upgrade" page reads to show the risk of each change from 1.14.0 on. Nothing changes in the server itself.
