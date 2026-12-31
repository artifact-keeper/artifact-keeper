---
section: Added
issues: [#7615]
risk: behavior-change
migration: none
affects: [api]
action_required: true
---
- **Migration assessments show administrators the current target visibility** (#7615). Each source shows the mapped key and expected create, reuse or conflict decision. Effective permissions remain unverified. For reuse, an unrestricted administrator must copy the reviewed reuse_fingerprint into config.approved_destinations under the source key when creating the transfer job. Reassess existing jobs without approval before restarting them.
