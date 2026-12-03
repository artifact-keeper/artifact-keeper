# Post-quantum readiness

This page lists which of Artifact Keeper's TLS connections offer hybrid
post-quantum key exchange, which do not, and how to check a running
deployment. The hybrid group is X25519MLKEM768: an X25519 key exchange and an
ML-KEM-768 key encapsulation combined. The session keys stay secret as long as
either part holds. That protects recorded traffic against later decryption by
a quantum computer ("harvest now, decrypt later").

Hybrid post-quantum key exchange is not the same as post-quantum
cryptography everywhere. Certificates and every signature Artifact Keeper
makes or checks are still classical (RSA, ECDSA, Ed25519). So are the
Postgres connection and anything else this page marks classical. What a
deployment offers is hybrid post-quantum key exchange on the paths listed
below, and nothing more.

## What is covered in 1.13.0

Artifact Keeper has three separate TLS stacks for its outbound connections.
They do not share a configuration, so each one is listed and reported on its
own.

| Path | Used by | Hybrid key exchange | Controlled by |
|---|---|---|---|
| rustls, process-default provider | Redis, sigstore/TUF, and outbound HTTP when `AK_TLS_PROVIDER=aws-lc-rs` moves it onto rustls | Offered first under the `aws-lc-rs` provider; never under `ring` | `AK_TLS_PROVIDER`, `AK_TLS_PQ` ([TLS crypto provider](../operations/tls-crypto-provider.md)) |
| native-tls (OpenSSL on Linux) | Outbound HTTP (upstream proxy fetches, peer sync, webhooks, SSO), object storage (S3, Azure, GCS), OpenSearch, LDAP, SMTP | Offered first when the linked OpenSSL is 3.5 or later and its configuration lists the group | The image's OpenSSL and `OPENSSL_CONF` ([outbound TLS key exchange](outbound-tls-key-exchange.md)) |
| Postgres (sqlx) | The database connection | **No.** sqlx builds its own rustls configuration on the ring provider, which has no ML-KEM group. Classical in 1.13.0. | Not configurable in 1.13.0 |

Inbound TLS (clients, package managers and browsers connecting to Artifact
Keeper) is not terminated by the backend at all; see below.

The other side has to support the hybrid group too. A peer that does not gets a
classical group in the same handshake, with no extra round trip, because the
client sends both an X25519MLKEM768 and an X25519 key share.

### Known gaps

- **Postgres is classical.** If the database link crosses a network you do
  not control, protect it at the network layer (a private network, or a VPN
  or service mesh that offers hybrid key exchange).
- **FIPS-enabled hosts.** The RHEL FIPS provider has no ML-KEM, so the UBI
  image on a FIPS-enabled host offers classical groups only on its OpenSSL
  paths.
- **Windows and macOS binaries.** native-tls is SChannel or
  Security.framework there, and what they offer depends on the OS version.
  Check with `/health` (below).
- **Signatures and certificates** are classical everywhere: TLS
  certificates, JWTs, webhook and plugin signatures, sigstore. Hybrid key
  exchange only protects the confidentiality of TLS traffic. At-rest
  encryption uses symmetric keys and no key exchange, so this page does not
  apply to it.

## Inbound TLS: configure your proxy

The backend serves plain HTTP. TLS for clients is terminated by whatever sits
in front of it: an ingress controller, a load balancer or a reverse proxy. Hybrid
key exchange on that leg is entirely the proxy's configuration.

- **Caddy** built with Go 1.24 or later offers X25519MLKEM768 by default. No
  configuration is needed. Check the Go version with `caddy build-info`.
- **Traefik and other Go-based proxies** built with Go 1.24 or later also
  offer it by default, unless the configuration sets an explicit curve list
  that leaves it out.
- **nginx** needs to be linked against OpenSSL 3.5 or later (`nginx -V`
  prints the version), with the group listed first:

  ```nginx
  ssl_protocols   TLSv1.3 TLSv1.2;
  ssl_ecdh_curve  X25519MLKEM768:X25519:prime256v1:secp384r1;
  ```

  With an older OpenSSL, nginx refuses to start with that line. Upgrade
  OpenSSL rather than dropping the group.
- **ingress-nginx and cloud load balancers** depend on the OpenSSL in the
  controller image or on the provider's TLS policy. Check their release notes
  for X25519MLKEM768 support.

Hybrid key exchange needs TLS 1.3. Clients that only speak TLS 1.2 get a
classical group.

To confirm what a proxy negotiates, connect with OpenSSL 3.5 or later and
look at the negotiated group:

```sh
openssl s_client -connect registry.example.com:443 -groups X25519MLKEM768 </dev/null 2>/dev/null \
  | grep -i 'negotiated\|group'
```

The handshake fails if the proxy does not offer the group.

## Checking a deployment: `/health` `crypto`

`GET /health` includes a `crypto` block with one entry per outbound TLS path
(#6733). The groups are what the running process actually offers: the rustls
entry is read from the installed provider. The native-tls entry is measured
by sending one ClientHello from a default native-tls client to a loopback
listener inside the process. The Postgres entry is sqlx's provider.

```json
"crypto": {
  "rustls": {
    "library": "aws-lc-rs",
    "kx_groups": ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"],
    "post_quantum": true,
    "used_by": ["redis", "sigstore/TUF", "outbound HTTP"]
  },
  "native_tls": {
    "library": "OpenSSL",
    "kx_groups": ["X25519MLKEM768", "X25519", "secp256r1", "X448", "secp521r1", "secp384r1"],
    "post_quantum": true,
    "used_by": ["object storage", "OpenSearch", "LDAP", "SMTP"]
  },
  "postgres": {
    "library": "ring",
    "kx_groups": ["X25519", "secp256r1", "secp384r1"],
    "post_quantum": false,
    "used_by": ["postgres (sqlx)"]
  }
}
```

| Field | Meaning |
|---|---|
| `library` | `ring` or `aws-lc-rs` for rustls; `OpenSSL`, `SChannel` or `Security.framework` for native-tls |
| `version` | The linked library's version string (`OpenSSL 3.5.5 27 Jan 2026`). Only with `EXPOSE_DETAILED_HEALTH=true`, because it fingerprints the build |
| `kx_groups` | The key exchange groups offered, in preference order. `null` if they could not be determined, with the reason in `error` |
| `post_quantum` | Whether an ML-KEM group is offered. `null` if the groups are unknown |
| `used_by` | The clients that use this path |

The report is computed once, on the first `/health` request, and never
changes `status`. All the settings it reflects (`AK_TLS_PROVIDER`,
`AK_TLS_PQ`, `OPENSSL_CONF`) are read at startup, so restart the process after
changing them.

`post_quantum: true` means the backend offers the hybrid group. Whether a
given connection uses it also depends on the server at the other end.

## Turning it off

Each path has a rollback that needs no rebuild:

- rustls: `AK_TLS_PQ=off` keeps the aws-lc-rs provider without ML-KEM, and
  `AK_TLS_PROVIDER=ring` returns to the previous provider.
- native-tls on the UBI image: `OPENSSL_CONF=/etc/pki/tls/openssl.cnf`
  returns to the stock RHEL policy.
