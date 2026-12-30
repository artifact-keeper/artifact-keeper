---
section: Fixed
issues: [#6458]
risk: behavior-change
migration: none
affects: [scanning, composer]
action_required: false
---
- **Grype inventories retain additional license IDs, references and conjunctive expressions for packages without vulnerability matches** (#6458). The first license keeps its original spelling. When it is a recognized ID or a license reference, later free text and alternatives are skipped without losing other recognized terms. A leading expression or free-text declaration still stands alone. Rescan existing artifacts and regenerate their SBOMs to see the change. Policies can flag newly visible terms.
