---
section: Fixed
issues: [#7505]
risk: behavior-change
migration: none
affects: [ldap, metrics]
action_required: false
---
- **LDAP reconcile refusals are now counted in a metric, and a small provider can change two users in one pass** (#7505). A pass that refused a provider's deactivations, admin demotions or group membership removals only logged an ERROR, and it refused again every hour, so a provider could go weeks without its group memberships applied and nothing to alert on. Each refusal now counts `ak_ldap_reconcile_refused_total{provider,reason}` (`reason`: `deactivate_cap`, `deactivate_last_admin`, `demote_cap`, `demote_last_admin`, `group_removal_cap`), and every successful group sync of a user, changed or not, counts `ak_ldap_reconcile_users_resynced_total{provider}`. Each pass publishes every enabled provider's series at 0, so `increase()` sees the first refusal. Both are documented in `docs/operations/ldap-reconcile.md`. The percentage cap (`LDAP_SYNC_MAX_DEACTIVATE_PERCENT`, default 10) allowed one user per pass on a provider with fewer than 20 checked users, so two users leaving a group at once was refused for good. Two users of a provider are now within the percentage cap as long as at least one of its users is left unchanged (2 of 3 goes through, 2 of 2 does not), larger batches still go by the percentage and `LDAP_SYNC_MAX_DEACTIVATE`, and `LDAP_SYNC_MAX_DEACTIVATE_PERCENT=0` still lets only one user through. The report field and log key `groups_resynced`, which counted users, is now `users_resynced`.
  **Upgrade note:** with `LDAP_SYNC_DEACTIVATE=true`, two users of a provider with fewer than 20 checked users that are gone in the same pass are now deactivated instead of refused, and the same goes for two admin demotions. `LDAP_SYNC_MAX_DEACTIVATE=1` limits every provider to one user per pass.
