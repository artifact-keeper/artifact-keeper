---
section: Added
issues: [#7223]
risk: none
migration: none
affects: [api]
action_required: false
---
- **Lifecycle policies can keep or select artifacts by label** (#7223). Every policy type takes `exclude.labels` and `match.labels`, an object of artifact label key to value such as `{"retain": "true"}`. An artifact that carries every label in `exclude.labels` is never deleted by the policy, in the preview and the run, and `match.labels` limits the policy to artifacts that carry every listed label. An empty value matches the key with any value, as in a sync policy's `match_tags`. Keys are 1 to 128 characters, values at most 256, at most 64 entries, an empty `match.labels` and anything else is a 400. Label exclusions protect from `size_quota_bytes` too (the artifact still counts toward the quota). Label writes need only `write` on the repository while deleting needs `delete`, so a user who may write but not delete can keep an artifact from a policy that excludes its label, and can also add a label a `match.labels` policy selects or remove a protecting label, which makes the next run soft-delete an artifact they could not delete themselves. A Remote's proxy-cache arm refuses either key like the other version selectors. A replica on 1.11 or later that predates this release rejects a policy that uses them with 400 `unknown key` rather than running it without the selector. Contributed by @nicola-preda.
