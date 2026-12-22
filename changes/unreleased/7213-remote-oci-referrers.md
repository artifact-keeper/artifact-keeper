---
section: Fixed
issues: [#7213]
---
- **The OCI Referrers API on a Remote repository answers with its upstream's referrers, or `404` when the upstream has none, instead of an empty index** (#7213). `GET /v2/<remote>/<image>/referrers/<digest>` read only the local subject table, which a Remote never fills, so it always answered `200` with an empty index. A client that gets `200` does not fall back to the referrers tag schema (`sha256-<hex>` tags), so `cosign verify` reported `no signatures found` and `oras discover` listed nothing for images signed on an upstream without a Referrers API, such as ghcr.io. The Remote now asks its upstream: an upstream index is listed (with the `artifactType` filter and `OCI-Filters-Applied` applied here), and an upstream `404` is answered as `404`, so clients read the signatures from the tag schema the Remote already proxies. An upstream that cannot answer gets the same `503` as a manifest pull. Hosted and Virtual repositories are unchanged.
