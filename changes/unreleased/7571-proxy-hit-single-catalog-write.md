---
section: Fixed
issues: [#7571]
risk: low
affects: [remote, database]
---
- **A proxy cache hit no longer writes its catalog row twice** (#7571). A streamed GET served from the cache bumped `last_accessed_at` on its `proxy_cache_artifacts` row when it recorded the download, and a background task that repairs missing catalog rows bumped the same row again at the same moment, so the two waited on each other's row lock and each waited for its own commit. The repair task now reads the row first and writes only when it is missing, still a placeholder, or was last accessed more than an hour ago. Downloads are counted as before. A cache hit that records no download (a HEAD) now updates `last_accessed_at` at most once an hour, so for entries reached only that way the `no_downloads_days` lifecycle rule and the proxy cache size cap see a time accurate to the hour.
