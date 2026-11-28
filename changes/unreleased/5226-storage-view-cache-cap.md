---
section: Added
issues: [#5226]
---
- **The repository storage view now shows a Remote's configured proxy-cache cap to repository admins** (#5226). `GET /api/v1/repositories/{key}/storage` adds `proxy_cache_cap_bytes` beside the usage figures; the field is omitted for viewers and anonymous callers because reading the cap itself requires repository admin.
