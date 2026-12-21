# Replication metrics

Peer replication exports its state on `/metrics`, so a stalled or failing peer can be alerted on without matching log text (#6550). Series are labeled by `peer_id`, the peer's id as `GET /api/v1/peers` lists it (the label `ak_peer_consecutive_failures` already used), and by `repository`, the repository key, where they are per subscription. Both label sets are bounded by configuration, not by traffic. `ak_peer_info` maps a `peer_id` to the peer's name for dashboards and alert text.

| Metric | Type | Labels | Value |
|---|---|---|---|
| `ak_peer_info` | gauge | `peer_id`, `peer` | 1 for every registered peer, 0 once it is removed; `peer` is its name |
| `ak_peer_up` | gauge | `peer_id` | 1 while the peer's status is `online` or `syncing`, else 0 |
| `ak_peer_last_heartbeat_timestamp_seconds` | gauge | `peer_id` | Unix time of the last successful heartbeat probe, absent until the first one |
| `ak_peer_consecutive_failures` | gauge | `peer_id` | failed probes or transfers in a row (#6565) |
| `ak_replication_tasks` | gauge | `peer_id`, `status` | sync tasks in `pending`, `in_progress` or `failed` |
| `ak_replication_oldest_pending_task_age_seconds` | gauge | `peer_id` | age of the peer's oldest pending task, 0 when none is pending |
| `ak_replication_subscription_info` | gauge | `peer_id`, `repository` | 1 for every current subscription, 0 once it is removed |
| `ak_replication_last_success_timestamp_seconds` | gauge | `peer_id`, `repository` | Unix time of the subscription's last completed replication: a delivered transfer, a run-now pass or a scheduled `mirror` pass |
| `ak_replication_transfers_total` | counter | `peer_id`, `result` | transfers that finished, `result` = `success` or `failure` (an unreachable peer counts as a failure) |
| `ak_replication_transferred_bytes_total` | counter | `peer_id` | bytes delivered to the peer |

The gauges are read from the database every 5 minutes (the first time 10 s after startup), so every replica reports the same values: aggregate them with `max`, not `sum`. A queue that drains goes back to 0, and so do `ak_peer_info`, `ak_peer_consecutive_failures` and `ak_replication_subscription_info` once their peer or subscription is removed. `ak_peer_up`, `ak_peer_last_heartbeat_timestamp_seconds` and `ak_replication_last_success_timestamp_seconds` are not zeroed, since 0 there would read as "down" or "not since 1970"; the exporter cannot drop a series, so a removed peer's or subscription's series keeps its last value until the process restarts. Join on the info gauges, as the alerts below do, to look only at current peers and subscriptions. The counters count the transfers each replica ran: aggregate them with `sum`.

Example alerts:

- a peer is down: `max by (peer_id) (ak_peer_up) == 0 and on (peer_id) max by (peer_id) (ak_peer_info) == 1` for 15m
- transfers keep failing: `sum by (peer_id) (rate(ak_replication_transfers_total{result="failure"}[15m])) > 0` and no successes
- the queue is behind: `max by (peer_id) (ak_replication_oldest_pending_task_age_seconds) > 3600`
- a subscription stopped replicating: `time() - max by (peer_id, repository) (ak_replication_last_success_timestamp_seconds > 0) > 86400 and on (peer_id, repository) max by (peer_id, repository) (ak_replication_subscription_info) == 1`, which also covers an artifact that was never queued (#6549)
