---
section: Changed
issues: [#7546]
risk: low
migration: none
affects: [npm]
action_required: false
---
- **The shared npm packument cache works on Infinispan** (#7546). `NPM_PACKUMENT_CACHE_REDIS_URL` can point at Infinispan's Redis protocol endpoint, but Infinispan 16.3 does not have `UNLINK`, so an invalidation failed, was logged as "Redis unavailable", and the metadata from before a publish came back a few seconds later. The cache now uses `DEL` on a server that does not know `UNLINK`. Redis keeps getting `UNLINK`.
