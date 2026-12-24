---
section: Added
issues: [#6550]
---
- **Peer replication metrics on `/metrics`** (#6550). Replication was visible only in log lines and `GET /api/v1/peers`, so an alert on a stalled peer had to match Loki text and could not measure lag. The backend now exports per peer `ak_peer_up`, `ak_peer_info`, `ak_peer_last_heartbeat_timestamp_seconds`, `ak_replication_tasks{status}`, `ak_replication_oldest_pending_task_age_seconds`, `ak_replication_transfers_total{result}` and `ak_replication_transferred_bytes_total`, and per subscription `ak_replication_subscription_info` and `ak_replication_last_success_timestamp_seconds`, which includes scheduled mirror passes. See `docs/operations/replication-metrics.md`.
