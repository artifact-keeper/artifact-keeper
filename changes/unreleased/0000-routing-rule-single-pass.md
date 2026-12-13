---
section: Security
issues: [#0000]
risk: low
migration: none
affects: [remote, cargo, composer]
action_required: false
---
- **Remote repository path templates copy text from the request verbatim** (#0000, GHSA-pmhv-9r7x-w9rh). Routing-rule rewrites and the Cargo and Composer upstream URL templates could expand placeholder text that came from the request, letting a client shape the upstream path beyond what the rule allowed; every template is now expanded in a single pass.
