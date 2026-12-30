---
section: Fixed
issues: [#6603]
risk: behavior-change
migration: online
affects: [npm, virtual]
action_required: false
---
- **Hosted npm versions now carry `dist.signatures`, and `/-/npm/v1/keys` publishes the instance key, so `npm audit signatures` passes for packages served from a Local, Staging or Virtual repository** (#6603). A Virtual forwarded the first Remote member's keys, so npm required a signature on every hosted package, found none, and exited 1 for any project that mixed internal and public packages. The backend now generates and persists one ECDSA P-256 key, signs each hosted version over `{name}@{version}:{integrity}`, and serves the key on `/-/npm/v1/keys`; a Virtual merges its Remote members' keys with this instance's key. Without a key the endpoint answers `404`, the answer npm treats as "no keys", instead of the old `501`. Signatures are deterministic for a given key, name, version and integrity, so hosted packument ETags stay stable across requests and replicas. Virtual packuments cached before the upgrade (in-process or Redis) can keep serving unsigned versions until their fresh window expires and the background refresh replaces them (5 minutes by default). The key is encrypted with `JWT_SECRET`: after a secret rotation it can no longer be decrypted and signing stays off, so restore the original `JWT_SECRET` or delete the single `npm_signing_keys` row (`id = 1`) to generate a fresh key on restart.
