---
section: Fixed
issues: [#6969]
risk: low
migration: none
affects: [storage]
action_required: false
---
- **Storage reindex and backup restore now coordinate with garbage collection before publishing artifact bytes/rows** (#6969). Reindex row inserts hold the GC upload guard so a concurrent GC delete cannot strand a live row without its object, and backup restore takes the same guard while writing restored objects to avoid the restore-vs-GC delete race.
