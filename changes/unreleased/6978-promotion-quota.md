---
section: Fixed
issues: [#6978]
risk: behavior-change
migration: none
affects: [api, database]
action_required: false
---
- **Single and bulk promotions check destination quotas before recording a copy** (#6978). A quota refusal rolls back the item and its approval. The root storage key enters the cleanup journal before copying.
