---
section: Added
issues: [#6754, #6728]
---
- **A canary check and advisory end-to-end runs for the TLS provider modes** (#6754, #6728). `scripts/ci/assert-tls-crypto-provider.sh` fails unless a running instance's `ak_tls_crypto_provider_info` names the expected provider, post-quantum setting and group list, which is what the 1.13.0 canary asserts before and after its soak. A new Windows TLS Smoke workflow starts the Windows binary under the default (aws-lc-rs with X25519MLKEM768 first), `AK_TLS_PQ=off` and `AK_TLS_PROVIDER=ring`, checks the startup line and the metric, proxies one HTTPS fetch and stops it, on every published release. The artifact-keeper-test `tls-pqc-provider` tier runs the same modes against Postgres, Redis, HTTPS upstreams, OpenSearch, MinIO, LDAP, SMTP and a mesh peer and records the negotiated groups. Both are advisory. See docs/operations/tls-crypto-provider.md.
