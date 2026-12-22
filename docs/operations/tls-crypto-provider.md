# TLS crypto provider and post-quantum key exchange

From 1.13.0 the backend's rustls clients (today: Redis) use the aws-lc-rs crypto provider and
offer hybrid post-quantum key exchange (X25519MLKEM768: FIPS 203 ML-KEM
combined with X25519) first. Two startup settings turn it down or off.

| Variable | Values | Default |
|---|---|---|
| `AK_TLS_PROVIDER` | `aws-lc-rs`, `ring` | `aws-lc-rs` |
| `AK_TLS_PQ` | `on`, `off` (also `true`/`false`, `1`/`0`, `yes`/`no`), `required` | `on`; ignored under `ring`, with a warning, except `required`, which refuses to start there |

Values are trimmed and case-insensitive. An unknown `AK_TLS_PROVIDER` logs an
error naming it and uses `ring`. An unknown `AK_TLS_PQ` (a typo such as
`require`) stops the process at startup with an error naming it, whatever
`AK_TLS_PROVIDER` is, so a typo never lands on classical groups.

They are read once at startup, by every entry point:

| Entry point | Reads the variables from |
|---|---|
| the server (`artifact-keeper`, including the Windows service) | the process environment, then the file named by `AK_ENV_FILE` (or `.env` in the working directory) for anything not already set; the Windows service reads its `config\.env` this way |
| `artifact-keeper db-migrate` | the process environment only; it does not load `.env` |
| `ak-mcp-introspector` | the process environment only |

## What each setting offers

| Setting | Provider | Key-exchange groups offered, in order |
|---|---|---|
| neither set (default) | aws-lc-rs | X25519MLKEM768, secp384r1, X25519, secp256r1 |
| `AK_TLS_PQ=off` | aws-lc-rs | secp384r1, X25519, secp256r1 (no ML-KEM group) |
| `AK_TLS_PQ=required` | aws-lc-rs | X25519MLKEM768 only |
| `AK_TLS_PROVIDER=ring` | ring | secp384r1, X25519, secp256r1 (the 1.12 provider) |

A server that supports the hybrid negotiates it. A server that does not
negotiates a classical group, so classical-only servers keep working, and TLS
1.2-only servers too. The classical groups put P-384 first (#6806), the only
one of the three the NSA PQC advisory keeps. Which one a server picks is its
own choice:

- The ClientHello carries one key share, for the first group: the hybrid, or
  P-384 with `AK_TLS_PQ=off` and `ring`. It leaves out the X25519 share that
  usually rides along with the hybrid, which a server that takes any share it
  supports (OpenSSL with a plain group list) would pick over P-384.
- A classical server that follows the client's order, or takes the share it
  is given, settles on P-384. Under the default that costs one
  HelloRetryRequest round trip on each new connection.
- A server that ranks its own groups (OpenSSL 3.5's default list puts X25519
  ahead of P-384) keeps its choice.

`AK_TLS_PQ=required` offers the hybrid and nothing else, on the connections
that follow these settings: the rustls process-default provider, which today
means Redis. Postgres (sqlx's own ring config) and the native-tls
connections ignore it. A Redis server without X25519MLKEM768, or one that
only speaks TLS 1.2, fails the handshake instead of settling on a classical
group. The npm packument cache then serves from its in-process layer and
logs a warning naming the Redis `host:port`, the error, and the groups
`required` offered. Turn it on once every rustls peer negotiates the hybrid;
managed Redis endpoints often do not yet. It needs aws-lc-rs: with
`AK_TLS_PROVIDER=ring`, or a provider value that would fall back to ring,
the server, `db-migrate` and `ak-mcp-introspector` refuse to start and name
both variables, rather than run classical groups only.

## What the setting reaches

| Connection | TLS stack | Follows these settings |
|---|---|---|
| Redis (`rediss://`) | rustls | yes |
| PostgreSQL | rustls with ring (sqlx builds its own provider) | no: classical in 1.13.0 |
| Outbound HTTPS: remote repositories, peer replication, webhooks, SSO/OIDC, scanners, the MCP introspector | native-tls: the linked OpenSSL on Linux, Schannel on Windows, Security.framework on macOS | no |
| S3 and STS (object_store), OpenSearch, LDAP, SMTP | native-tls | no |

The native-tls connections offer whatever the linked TLS library offers.
OpenSSL 3.5 (the release binaries and the Alpine image link it) offers
X25519MLKEM768 by default; older system OpenSSL versions do not. Post-quantum
key exchange on those paths is tracked in #6752.

## Checking what is in effect

At startup the backend logs one line:

```text
INFO rustls crypto provider installed (...) tls_provider="aws-lc-rs" tls_pq="on" tls_kx_groups=X25519MLKEM768,secp384r1,X25519,secp256r1
```

and exports a metric:

```text
ak_tls_crypto_provider_info{provider="aws-lc-rs",pq="on",kx_groups="X25519MLKEM768,secp384r1,X25519,secp256r1"} 1
```

## Rolling back

Both variables are rollback switches; neither needs a rebuild or a data
change.

**Symptom to look for:** after the upgrade, a `rediss://` connection that
times out or is reset during the handshake. With the hybrid on, the
ClientHello carries an ML-KEM key share of about 1.2 KB, so it no longer fits
in one TCP segment. A middlebox, proxy or managed Redis endpoint that cannot
handle a ClientHello split across segments drops it, where a classical-only
ClientHello used to get through. Set `AK_TLS_PQ=off` first.

If a TLS connection from Redis fails after the upgrade:

1. Set `AK_TLS_PQ=off` and restart. This removes every ML-KEM group and keeps
   aws-lc-rs.
2. If that does not clear it, set `AK_TLS_PROVIDER=ring` and restart. This is
   the 1.12 provider, with P-384 first.

## Verifying a deployment

`scripts/ci/assert-tls-crypto-provider.sh` reads `ak_tls_crypto_provider_info`
from a running instance and fails unless it names the expected provider, PQ
setting and group list. It is the assertion the canary operator runs before and
after the soak (RELEASING.md, step 9):

```bash
ADMIN_USER=admin ADMIN_PASS=... \
  scripts/ci/assert-tls-crypto-provider.sh https://ak.example aws-lc-rs on \
  X25519MLKEM768,secp384r1,X25519,secp256r1
```

Two advisory checks exercise the modes end to end (#6754); neither gates a
release:

- The `tls-pqc-provider` tier in artifact-keeper-test runs every mode against
  real peers behind a TLS terminator that logs the negotiated group: Postgres
  with `sslmode=verify-full` (and `db-migrate` over it), Redis through a relay
  that splits the ClientHello across segments, PQC-capable, classical-only,
  hybrid-only and TLS 1.2-only HTTPS upstreams, OpenSearch, MinIO, LDAPS and
  StartTLS, SMTP 465 and 587, and a mesh peer on `ring`.
- The Windows TLS Smoke workflow starts the Windows binary in each mode, checks
  the startup line and the metric, fetches through a remote repository, and
  terminates it (a forced stop, not a graceful shutdown). `release.yml`
  dispatches it with the release's Windows asset for every tag, without
  waiting for its verdict; it also runs by hand and on pull requests that
  change it, against a cross-build.

## What this is not

Hybrid key exchange protects the confidentiality of these TLS sessions against
later decryption. It does not make signatures post-quantum (JWT, OIDC and
artifact signing are classical), it does not change inbound TLS (terminated at
your ingress or proxy), and it is not a FIPS 140-3 mode.
