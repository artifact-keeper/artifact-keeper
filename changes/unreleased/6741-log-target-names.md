---
section: Changed
issues: [#6741]
risk: behavior-change
migration: none
affects: [all]
action_required: false
---
- **Some log lines carry a new module name** (#6741). Code moved from the API layer to the service, storage and utility layers, and a log line's target is the module it was written in: for example, webhook delivery now logs as `artifact_keeper_backend::services::webhook_delivery` instead of `artifact_keeper_backend::api::handlers::webhooks`. A `RUST_LOG` filter or a log alert that names a single module may need the new name; the default filter and a filter on `artifact_keeper_backend` are not affected.
