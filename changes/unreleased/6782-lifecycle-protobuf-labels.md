---
section: Fixed
issues: [#6782]
---
- **Lifecycle policies no longer sweep a protobuf module's labels** (#6782). A module's `_labels` index row (`version = '_labels'`) was a candidate like any commit, so a `max_versions` run could soft-delete it and wipe every label of the module, and it took one of the `keep` slots. Every policy type (`max_versions`, `max_age_days`, `no_downloads_days`, `composite`, `tag_pattern_keep`, `tag_pattern_delete`, `size_quota_bytes`), in the preview and the run, now leaves that row out of its candidates on protobuf repositories. The `"exclude": {"versions": ["_labels"]}` workaround is no longer needed. A label index an earlier sweep deleted keeps its labels when it is restored from the trash, before the trash retention purges it and before the module's next label change (a push or CreateOrUpdateLabels): a label write while it is deleted revives the row with only the labels that write names.
