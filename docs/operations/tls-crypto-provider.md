# TLS crypto provider and post-quantum key exchange

Artifact Keeper 1.13.0 adds two startup settings that choose the TLS crypto
provider for outbound connections and turn on hybrid post-quantum key exchange
(X25519MLKEM768, FIPS 203 ML-KEM combined with X25519). Both are opt-in. With
neither set, nothing changes from 1.12.

| Variable | Values | Default |
|---|---|---|
| `AK_TLS_PROVIDER` | `ring`, `aws-lc-rs` | `ring` |
| `AK_TLS_PQ` | `on`, `off` (also `true`/`false`, `1`/`0`, `yes`/`no`) | `on` under `aws-lc-rs`; ignored under `ring` |

Values are trimmed and case-insensitive. They are read once at startup by
every entry point: the server, `artifact-keeper db-migrate` and
`ak-mcp-introspector`.

## What each setting offers

| Setting | Key-exchange groups offered, in order |
|---|---|
| neither set, or `AK_TLS_PROVIDER=ring` | X25519, secp256r1, secp384r1 |
| `AK_TLS_PROVIDER=aws-lc-rs` (`AK_TLS_PQ` unset or `on`) | X25519MLKEM768, X25519, secp256r1, secp384r1 |
| `AK_TLS_PROVIDER=aws-lc-rs`, `AK_TLS_PQ=off` | X25519, secp256r1, secp384r1 (no ML-KEM group) |

A server that supports the hybrid negotiates it; a server that does not
negotiates X25519 or one of the NIST curves, so classical-only servers keep
working.

## What the setting reaches

| Connection | Default (`ring`) | `aws-lc-rs` |
|---|---|---|
| Outbound HTTPS: remote repositories, peer replication, webhooks, SSO/OIDC, scanners, the MCP introspector | the platform TLS stack (OpenSSL on Linux, Schannel on Windows, Security.framework on macOS), as before | rustls with aws-lc-rs and the groups above |
| Redis (`rediss://`) | rustls with ring | rustls with aws-lc-rs and the groups above |
| S3 and STS (object_store) | the platform TLS stack | unchanged: the platform TLS stack |
| PostgreSQL | rustls with ring (sqlx's own provider) | unchanged: ring |
| LDAP, SMTP, OpenSearch | the platform TLS stack | unchanged |

Under the platform TLS stack the groups depend on the linked library: the
release binaries and the Alpine image link OpenSSL 3.5, which already offers
X25519MLKEM768 by default; older system OpenSSL versions do not.

Moving outbound HTTPS onto rustls also changes what those connections accept:
rustls does not speak TLS 1.0 or 1.1. Custom CA certificates
(`CUSTOM_CA_CERT_PATH`) keep working.

## Checking what is in effect

At startup the backend logs one line:

```text
INFO TLS crypto provider installed tls_provider="aws-lc-rs" tls_pq=true tls_kx_groups=X25519MLKEM768,X25519,secp256r1,secp384r1 reqwest_tls="rustls"
```

and exports a metric:

```text
ak_tls_crypto_provider_info{provider="aws-lc-rs",pq="on",kx_groups="X25519MLKEM768,X25519,secp256r1,secp384r1"} 1
```

An unknown value of either variable logs an error naming it and falls back to
`ring`. `AK_TLS_PQ` set while the provider is `ring` logs a warning and is
ignored.

## Rolling back

Both variables are rollback switches; neither needs a rebuild or a data
change. After opting in, if a TLS connection fails:

1. Set `AK_TLS_PQ=off` and restart. This removes every ML-KEM group and keeps
   aws-lc-rs.
2. If that does not clear it, set `AK_TLS_PROVIDER=ring` (or unset it) and
   restart. This is the 1.12 behaviour.

## What this is not

Hybrid key exchange protects the confidentiality of outbound TLS sessions
against later decryption. It does not make signatures post-quantum (JWT, OIDC,
artifact signing are classical), it does not change inbound TLS (terminated at
your ingress or proxy), and it is not a FIPS 140-3 mode.
