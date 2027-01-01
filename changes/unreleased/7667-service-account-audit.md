---
section: Fixed
issues: [#7667]
risk: none
migration: none
affects: [api]
action_required: false
---
- **Creating, editing, deactivating and deleting a service account is now recorded in the audit log** (#7667). Only its tokens were. The entries use the actions of normal users (`USER_CREATED`, `USER_UPDATED`, `USER_DELETED`), carry `"is_service_account": true`, and name the administrator and the account.
