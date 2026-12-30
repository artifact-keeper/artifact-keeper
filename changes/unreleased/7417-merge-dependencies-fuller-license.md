---
section: Fixed
issues: [#7417]
risk: behavior-change
migration: none
affects: [scanning, composer]
action_required: false
---
- **SBOM generation and license policy now see every conjunctive license term reported for a dependency** (#7417). When multiple scanners reported the same component, `merge_dependencies` kept whichever row the query returned first, so a short row such as `ISC` could hide `MIT AND LicenseRef-PSF-2.0 AND ISC` from the SBOM and from allowlists and denylists. On a collision it now prefers the license whose canonical conjunctive terms are a strict subset of another's (and fills in a missing license), whichever order the rows arrive in; disjoint licenses and `OR` alternatives are never widened. Rescan affected artifacts and regenerate their SBOMs to see the additional terms, which can change policy verdicts.
