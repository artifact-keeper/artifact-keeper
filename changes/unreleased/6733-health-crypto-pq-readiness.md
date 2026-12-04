---
section: Added
issues: [#6733]
---
- **`/health` reports which TLS key exchange each outbound connection offers, and a new "Post-quantum readiness" page explains it** (#6733). A new `crypto` block has one entry per TLS stack. `rustls` covers Redis and sigstore/TUF, and is read from the installed provider. `native_tls` covers outbound HTTP, object storage, OpenSearch, LDAP and SMTP; it is the linked OpenSSL on Linux, and its groups are measured by sending one ClientHello from a default native-tls client to a loopback listener. `postgres` is sqlx's own ring configuration and is reported classical. Each entry lists the offered groups in order and whether they include hybrid post-quantum key exchange (X25519MLKEM768). The report is built at startup, off the request path. The OpenSSL version string and raw measurement errors are only included with `EXPOSE_DETAILED_HEALTH=true`. The field is additive and never changes `status`.

  `docs/security/post-quantum-readiness.md` lists what is and is not covered: Postgres and all signatures stay classical. It also explains how to offer hybrid key exchange on inbound TLS, which your proxy terminates: Caddy and other Go 1.24+ proxies offer it by default, and nginx needs OpenSSL 3.5 or later.
