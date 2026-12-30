---
section: Fixed
issues: [#6637]
risk: low
migration: none
affects: [docker, replication]
action_required: false
---
- **A replicated image layer whose storage read fails part-way is always recorded as a storage read error** (#6637). When the peer answered with a success before the body had ended, the task went on as if the layer had arrived. The receiver checks every layer against its digest and refuses a short one, so no broken image was stored; the sender now names the failed read itself.
