---
section: Changed
issues: [#6731, #6728]
---
- **The backend's rustls connections now use aws-lc-rs and offer hybrid post-quantum key exchange (X25519MLKEM768) by default, with no-rebuild rollbacks** (#6731, #6728). Redis (`rediss://`), and any client that takes rustls's process-default provider, offers X25519MLKEM768 first, then X25519, P-256 and P-384, so a post-quantum-capable server negotiates the hybrid and a classical-only or TLS 1.2-only server keeps working. `AK_TLS_PQ=off` removes every ML-KEM group; `AK_TLS_PROVIDER=ring` restores the 1.12 provider. An unknown value of either variable logs an error and uses ring. The server, `db-migrate` and `ak-mcp-introspector` apply the same setting, log it at startup, and the server exports `ak_tls_crypto_provider_info`. Outbound HTTPS, S3, OpenSearch, LDAP and SMTP stay on native-tls (the linked OpenSSL), and PostgreSQL keeps ring. See docs/operations/tls-crypto-provider.md.
