---
section: Fixed
issues: [#7253]
---
- **A Conda subdir or file name with an encoded `/` or `\` answers 400** (#7253). The package route joined its decoded segments into the upstream path and cache key, so `noarch/shards%2F<hex>.msgpack.zst` reached a Remote's upstream as the shard path and was served past the shard route's address check, on the Remote and through a Virtual. The package, sidecar and attestation routes now refuse a separator in either segment before anything is looked up or fetched, and a warm skips such an entry.
