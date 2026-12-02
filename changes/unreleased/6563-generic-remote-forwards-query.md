---
section: Fixed
issues: [#6563]
---
- **A Generic Remote now forwards the request's query string to its upstream and caches each query variant separately** (#6563). The download route passed only the path to the upstream and keyed the proxy cache on the path alone, so an upstream that answers by query was proxied wrongly: `dl/?mode=json` against `https://go.dev` fetched the HTML downloads page instead of the JSON release index, cached it under `dl`, and every later request for any variant was served that HTML. The client's query is now appended to the upstream request and is part of the cache key, so `dl/` and `dl/?mode=json` are two entries. `version`, which the route reads itself, is not forwarded. Parameters keep the client's order and are re-encoded in one canonical form. Requests without a query, and Remotes of every other format, are unchanged.
