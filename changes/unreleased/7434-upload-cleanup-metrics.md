---
section: Added
issues: [#7434]
risk: low
migration: none
affects: [storage, docker, metrics]
action_required: false
---
- **Storage GC now reports the size and oldest row age of the eligible OCI upload cleanup queue** (#7434). Failed storage deletes from this queue, including blob retries, increment `ak_storage_gc_delete_failures_total{sweep="upload_cleanup_keys"}`.
