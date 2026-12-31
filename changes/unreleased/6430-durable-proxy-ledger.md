---
section: Changed
issues: [#6430]
risk: behavior-change
migration: one-way
affects: [database, storage]
action_required: true
---
- Proxy catalog fills now follow database commit durability and append usage deltas (#6430). Stop old replicas before migration 517. Start only upgraded replicas afterwards. Remove the obsolete catalog commit override and query the effective usage view for current totals.
