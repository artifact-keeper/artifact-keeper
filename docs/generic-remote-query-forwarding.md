# Query parameters through a Generic Remote

A Generic Remote fetches `/{repo}/download/{path}` from its upstream as
`{upstream_url}/{path}` and caches the answer under `{path}`. By default the
request's query string is dropped: it reaches neither the upstream nor the
cache key (#6563).

Some upstreams answer different content on one path by query. The Go
downloads page is one: `https://go.dev/dl/` is HTML, while
`https://go.dev/dl/?mode=json` (and `?mode=json&include=all`) is the JSON
release index Go tooling reads.

## Turning it on

An administrator names the parameters a Generic Remote forwards:

```bash
curl -X PATCH "$AK/api/v1/repositories/go-dev-remote" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"generic_forwarded_query_params": ["mode", "include"]}'
```

Then `GET /api/v1/repositories/go-dev-remote/download/dl/?mode=json&include=all`
fetches `https://go.dev/dl/?include=all&mode=json`, and `dl/`, `dl/?mode=json`
and `dl/?mode=json&include=all` are three separate cache entries.

The setting is accepted on create too, is read back as
`generic_forwarded_query_params` on a Generic Remote (an empty list when never
set), and is refused (`400`) on any other repository. Send `[]` to turn
forwarding off again. It is stored in `repository_config` under
`generic_forwarded_query_params`.

## Rules

- Only the named parameters are forwarded. Anything else in the request
  (cache busters such as `?t=<timestamp>`, unrelated parameters) is dropped,
  so it can neither reach the upstream nor create another cache entry.
- **Each distinct value of a named parameter is its own upstream fetch and
  its own full cache entry** (`?mode=a1`, `?mode=a2`, ... are separate
  entries). Name only parameters that take a small, fixed set of values,
  such as `mode=json` or `include=all`. A parameter that carries free text,
  an identifier or a timestamp lets any client fill the proxy cache.
- A forwarded query longer than 512 bytes is refused with `400` instead of
  being fetched and cached.
- Allow-list matching is exact and case-sensitive: `mode` forwards `mode`,
  not `Mode` or `MODE`. A percent-encoded spelling of the name (`%6Dode`) is
  decoded first and matches.
- Forwarded parameters are sorted by name (a repeated name keeps the order the
  client sent, and an identical pair is sent once) and form-encoded again, so
  `?mode=json&include=all` and `?include=all&mode=json` share one cache entry.
- Forwarded values are part of the cache key, so they appear in proxy-cache
  paths and in proxy download statistics. Never allow-list a parameter that
  carries a secret.
- Credentials and the route's own parameters are never forwarded and are
  refused in the list, matched without regard to case and after decoding
  (`%74icket` is `ticket`): `ticket` (the Artifact Keeper download ticket),
  `version`, `token`, `access_token`, `api_key`, `apikey`, `key`, `auth`,
  `password`, `sig`, `signature`, the Azure SAS fields `sv`, `se` and `sp`,
  and any `X-Amz-*` or `X-Goog-*` name.
- Names are 1 to 64 characters of letters, digits, `.`, `_` and `-`; at most
  16 per Remote.
- When a routing rule rewrites the path to a target that already carries a
  query, the target's parameters win: a client value for a name the target
  already sets is dropped.

## Not covered

- Virtual repositories: a download through a Virtual that has a Generic Remote
  member does not forward the query to that member (#6712).
- Other formats: Remotes of every other format keep their format's own query
  handling.
