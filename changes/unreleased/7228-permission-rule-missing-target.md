---
section: Fixed
issues: [#7228]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **A permission rule can no longer name a target that does not exist** (#7228). `POST /api/v1/permissions` and `PUT /api/v1/permissions/{id}` now answer 400 when `target_id` does not name an existing repository, project or group, a live artifact, or the nil `system` sentinel, and when `target_type` is none of these. Before, the rule was stored and listed with `target_name: null`. The write holds the target row until it commits, so a rule written while its target is deleted is either refused or removed with the target. A scheduler pass every hour removes the rules whose target is gone: artifact rules after the artifact is hard deleted (repository delete, trash purge, lifecycle) and rules restored from an older backup. A rule on a soft-deleted artifact stays until the artifact is purged. Contributed by @nicola-preda.
