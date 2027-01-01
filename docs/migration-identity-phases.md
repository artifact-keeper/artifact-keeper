# Identity phases in server migration reports

`include_users`, `include_groups`, and `include_permissions` are opt-in. The server assesses a selected phase when you run an assessment. Artifactory assessment counts users, groups, or repository permission targets through the source's administrative list APIs. An unavailable endpoint, unreadable response, or denied request leaves the count unknown.

`GET /api/v1/migrations/{id}/assessment` returns an `identity_phases` object keyed by `users`, `groups`, and `permissions`. Each entry has a `status` and a nullable `source_count`.

| Assessment status | Meaning |
| --- | --- |
| `disabled` | The job left the phase off. |
| `unassessed` | The job has no recorded assessment for the phase. |
| `unsupported` | This source type has no supported listing for the phase. |
| `failed` | The source listing attempt failed. |
| `completed` | The source listing succeeded. A count of zero verifies an empty list. |

Use `source_count` for a verified count. The compatibility fields `users_count`, `groups_count`, and `permissions_count` can still show zero when the corresponding count is unknown.

`GET /api/v1/migrations/{id}/report` adds `summary.identity_phases`. Each entry carries the same `assessment` and an `execution` status. `disabled` means the operator left the phase off. `not_run` records a requested phase on a job that stopped before completion. `skipped` applies to dry runs and phases whose recorded items were all skipped. `failed` means the item ledger contains a phase failure. `unsupported` means the job requested an import the server worker does not implement.

The server continues transferring repository content when an identity import is requested. A job that would otherwise complete is marked `completed_with_errors`, with the unsupported phases listed in `error_summary` and the report warnings. Dry runs use the same job status and report the identity execution as skipped. Resuming a job retains its identity options and assessment. Earlier reports gain phase information from their saved configuration and item ledger. An older job that saved identity options as true is reported as having requested those phases.

See the Artifactory administrative list API reference for source endpoint availability. [JFrog security API deprecations](https://docs.jfrog.com/integrations/docs/deprecated-jfrog-apis)
