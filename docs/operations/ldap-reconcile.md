# LDAP directory reconcile

Every `LDAP_SYNC_INTERVAL` seconds (default 3600, `0` disables) one replica re-reads each active LDAP user from the directory of the provider they logged in through, re-syncs their LDAP-managed group memberships and admin status, and, with `LDAP_SYNC_DEACTIVATE=true`, deactivates users the directory no longer has (#3830). The settings are described in `.env.example`.

## Caps

A pass that would change too many users of one provider at once changes none of them and logs an ERROR. The same cap applies to deactivations, admin demotions and group membership removals, each counted per provider:

- more than `LDAP_SYNC_MAX_DEACTIVATE` users (default 25) is refused
- more than `LDAP_SYNC_MAX_DEACTIVATE_PERCENT` percent of the provider's checked users (default 10) is refused, except for a single user, and for two users as long as at least one user of the provider is left unchanged (#7505). So 2 of 3 users go through, 2 of 2 do not. With the percentage at `0` only the single user is let through

Demotions and deactivations also never remove the last active admin.

A refused batch is refused again on every pass until the directory or the settings change, so alert on refusals rather than reading the log. Deactivations are capped and counted with `LDAP_SYNC_DEACTIVATE=false` too, where a refusal means the gone users are not even reported one by one.

## Metrics

| Metric | Type | Labels | Moves when |
|---|---|---|---|
| `ak_ldap_reconcile_refused_total` | counter | `provider`, `reason` | a pass refuses a provider's batch |
| `ak_ldap_reconcile_users_resynced_total` | counter | `provider` | a user's LDAP-managed group memberships are synced from the directory, whether or not one changed (every present user, every pass, when the provider has group sync) |

`provider` is the LDAP provider's name. `reason` is one of:

| Value | Refused |
|---|---|
| `deactivate_cap` | deactivations over the caps |
| `deactivate_last_admin` | deactivations that would leave no active admin |
| `demote_cap` | admin demotions over the caps |
| `demote_last_admin` | admin demotions that would leave no active admin |
| `group_removal_cap` | group membership removals over the caps |

Every pass publishes each enabled provider's series at 0, so an alert on `increase()` sees the first refusal. They reset on restart. Only the replica that ran the pass counts it, so sum across replicas:

```promql
# Any refused LDAP reconcile batch in the last two hours
sum by (provider, reason) (increase(ak_ldap_reconcile_refused_total[2h])) > 0
```
