---
section: Changed
issues: [#7424]
---
- **The `AK_TLS_PROVIDER=ring` fallback now sets its key-exchange order itself: X25519, secp256r1, secp384r1** (#7424). Newer versions of the rustls TLS library change that order. This keeps the fallback the same as in 1.12, whichever rustls version Artifact Keeper is built with. The default TLS provider is not affected.
