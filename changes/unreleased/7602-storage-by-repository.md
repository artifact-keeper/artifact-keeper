---
section: Fixed
issues: [#7602]
risk: low
migration: none
affects: [api, web-ui]
action_required: false
---
- **Storage by Repository no longer counts container images several times** (#7602). The analytics breakdown and the daily per-repository snapshots added the full image size for every tag, so a container repository could look larger than the whole registry. They now read the same accounting as quotas and the dashboard total, and the breakdown adds up to that total. The metric `ak_storage_used_bytes` does too; with a storage quota set it used to jump between two values. Snapshots taken before the update keep their old figures, so the trend of a container repository can drop once.
