---
section: Fixed
issues: [#7213]
risk: behavior-change
migration: none
affects: [docker, remote]
action_required: false
---
- **The OCI Referrers API on a Remote repository answers with its upstream's referrers, or `404` when the upstream has none, instead of an empty index** (#7213). `GET /v2/<remote>/<image>/referrers/<digest>` read only the local subject table, where a Remote has just the referrers already pulled through it, so it answered `200` with an empty index for any other image. A client that gets `200` does not fall back to the referrers tag schema (`sha256-<hex>` tags), so `cosign verify` reported `no signatures found` and `oras discover` listed nothing for images signed on an upstream without a Referrers API, such as ghcr.io. The Remote now asks its upstream: an upstream index is listed (with the `artifactType` filter and `OCI-Filters-Applied` applied here), and an upstream `404` is answered as `404`, so clients read the signatures from the tag schema the Remote already proxies. An upstream that pages its referrers is listed in full (up to 16 pages). When the Remote is cache-only or the upstream cannot answer, the Remote lists the referrers it has cached by proxying them; with none cached it answers `404` (cache-only), or the `503`, `502` or `429` a manifest pull answers. Hosted and Virtual repositories are unchanged.
