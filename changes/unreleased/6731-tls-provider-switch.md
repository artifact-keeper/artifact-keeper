---
section: Added
issues: [#6731, #6728]
---
- **Opt-in post-quantum key exchange for outbound TLS, with a runtime choice of crypto provider** (#6731, #6728). `AK_TLS_PROVIDER=aws-lc-rs` installs the aws-lc-rs rustls provider and moves outbound HTTPS (remote repositories, replication, webhooks, SSO, scanners) and Redis onto it; with it, `AK_TLS_PQ` (default `on`) offers the hybrid X25519MLKEM768 group first, and `AK_TLS_PQ=off` offers no ML-KEM group at all. With neither variable set nothing changes: ring stays the provider and outbound HTTPS stays on the platform TLS stack. An unknown value logs an error and uses ring. The server, `db-migrate` and `ak-mcp-introspector` all apply the same setting, log it at startup and export `ak_tls_crypto_provider_info`. PostgreSQL, S3/STS, LDAP, SMTP and OpenSearch are unchanged. Rollback is `AK_TLS_PQ=off`, then `AK_TLS_PROVIDER=ring`, with no rebuild. See docs/operations/tls-crypto-provider.md.
