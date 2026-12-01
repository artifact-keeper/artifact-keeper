---
section: Fixed
issues: [#6572]
---
- **`npm audit signatures` works through a Remote or Virtual npm repository** (#6572). A proxied packument kept the upstream's `dist.attestations.url`, and npm keeps only the pathname of that URL and resolves it against the registry's origin, so for a registry under `/npm/<repo>/` it asked `/-/npm/v1/attestations/...` outside any repository and failed with `E404` on every package with provenance. The URL now points at the repository's own attestation endpoint, `/npm/<repo>/-/npm/v1/attestations/<pkg>@<version>`, which already proxied the upstream's answer. A packument cached before the upgrade keeps the upstream URL until its metadata TTL expires
