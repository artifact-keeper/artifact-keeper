---
section: Fixed
issues: [#7685]
risk: behavior-change
migration: none
affects: [api, web-ui]
action_required: true
---
- **With several enabled quality gates on one level, the newest one applies, and editing a gate no longer changes which one that is** (#7685). When a repository had two enabled gates, or there were two enabled global gates, the order between them was not defined, so changing only a description could put the other gate in force. The gate created last now applies, the same rule as for license policies. A gate of the repository still goes before a global one.

  Upgrade: if two or more gates are enabled on one level, the gate in force may change with this release. The newest one wins even if it is looser than the one that applied before. To find such gates, list them with `GET /api/v1/quality/gates` and look for more than one entry with `is_enabled: true` and the same `repository_id` (`null` for global gates); the one with the latest `created_at` applies. Disable the gates that should not apply.
