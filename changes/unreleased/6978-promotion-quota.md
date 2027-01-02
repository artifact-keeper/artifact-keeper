---
section: Fixed
issues: [#6978]
risk: behavior-change
migration: none
affects: [api, database]
action_required: false
---
- **Single, bulk and approved promotions check destination quotas before recording a copy** (#6978). A quota refusal rolls back the item and its approval. Storage keys enter the cleanup journal before copying. Existing OCI layers are excluded from the charge.
