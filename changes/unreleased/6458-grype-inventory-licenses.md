---
section: Fixed
issues: [#6458]
risk: behavior-change
migration: none
affects: [scanning, composer]
action_required: false
---
- **Scanner inventories retain distinct license declarations for policy checks** (#6458). Grype keeps license lists from both inventory and vulnerability matches, including free text and alternatives. Repeated package records preserve additional declarations. Trivy retains bounded evidence for denied operands in wrapped expressions while keeping those expressions opaque to allowlists. Rescan existing artifacts and regenerate their SBOMs to see the change. Policies can flag newly visible terms.
