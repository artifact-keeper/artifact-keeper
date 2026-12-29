---
section: Fixed
issues: [#6969]
risk: low
migration: none
affects: [storage]
action_required: false
---
- **Storage reindex and backup restore now coordinate with garbage collection so a restored artifact row cannot be left without its object** (#6969). Reindex row inserts hold the GC upload guard, while backup restore waits out fresh GC delete leases before writing (without holding a transaction across the write), stops before the table pass if a lease outlasts that wait, and re-checks restored objects behind the guard after their rows commit, rewriting any object GC removed in between.
