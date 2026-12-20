---
section: Fixed
issues: [#7217]
risk: low
migration: online
affects: [api, database, web-ui]
action_required: false
---
- **Deleting a repository or a group now removes the permission rules that target it** (#7217). A permission rule names its target by `(target_type, target_id)` with no foreign key, so after a repository delete job finished, or a group was deleted, the rules on it stayed: `GET /api/v1/permissions` kept listing them with `target_name: null` and the Permissions page showed the id. A repository or group created under the same key or name never matched them, a rule names the target id and a new row gets a new one. Migration 481 adds `AFTER DELETE` triggers on `repositories` and `groups` that remove the target's rules in the deleting statement, so the delete job's row delete, `DELETE /api/v1/groups/{id}` and every other delete path take them along, and it removes the rules earlier deletes left behind. Rules on other targets, and the users and groups they name, are untouched. Contributed by @nicola-preda.
