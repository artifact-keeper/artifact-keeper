# Outbound TLS key exchange (OpenSSL paths)

Most of the backend's outbound TLS runs on native-tls, not rustls:
reqwest (upstream proxy fetches, peer sync, webhooks, SSO, the MCP
introspector), object_store (S3 including IRSA/STS, Azure, GCS), OpenSearch,
LDAP and SMTP. native-tls is OpenSSL on Linux, SChannel on Windows and
Security.framework on macOS. So the key exchange these connections offer is
decided by the TLS library the binary runs with and its configuration, not by
the rustls crypto provider, which covers Redis and the other rustls clients
(#6731). Postgres (sqlx) has its own rustls configuration and is
classical in 1.13.0.

This page covers the native-tls paths only (#6752). Inbound TLS is terminated
by your ingress or reverse proxy, not by the backend.

## What each build offers

| Build | TLS library | Offered first | Classical fallbacks |
|---|---|---|---|
| UBI 9 image (`ghcr.io/artifact-keeper/artifact-keeper-backend`) | system OpenSSL 3.5.x, RHEL crypto policy DEFAULT plus the image's override | X25519MLKEM768 | X25519, P-256, P-384, and the rest of the DEFAULT policy's list |
| UBI 9 image on a FIPS-enabled host | system OpenSSL in FIPS mode (the RHEL FIPS provider has no ML-KEM) | no hybrid group; P-256 | P-384 and the other FIPS-approved groups |
| Alpine image (`Dockerfile.backend.alpine`, not published today) and the Linux release binaries | OpenSSL 3.5.5 compiled in (`vendored-openssl`), configuration from `OPENSSL_CONF` or `/usr/local/ssl/openssl.cnf` if present | X25519MLKEM768 (OpenSSL 3.5's default list) | X25519, P-256, P-384 |
| macOS release binaries | Security.framework | not verified | not verified |
| Windows binary | SChannel | whatever Windows offers; see below | whatever Windows offers |

Hybrid key exchange is only negotiated when the server also supports it. A
server that does not gets a classical group from the same handshake (the
client sends both an X25519MLKEM768 and an X25519 key share), with no extra
round trip.

## How the UBI image does it

RHEL's DEFAULT crypto policy lists no ML-KEM group, so the stock image offered
classical key exchange only, although its OpenSSL supports ML-KEM. The image
now ships `/etc/pki/tls/openssl-artifact-keeper.cnf`, which includes the stock
`/etc/pki/tls/openssl.cnf` unchanged and overrides only the `Groups` setting:

```
Groups = *?X25519MLKEM768/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:...
```

The classical part is the DEFAULT policy's own list, read from the image at
build time. The `?` makes OpenSSL skip X25519MLKEM768 where it is not
available (FIPS mode), so the image keeps working with classical groups. The
image sets `OPENSSL_CONF` to this file. Cipher suites, signature algorithms and
protocol versions are still the DEFAULT policy's.

### Turning it off

Set the environment variable back to the stock file. No rebuild is needed:

```
OPENSSL_CONF=/etc/pki/tls/openssl.cnf
```

If you mount your own OpenSSL configuration, point `OPENSSL_CONF` at it; the
image's file is then not read at all.

## Checking a deployment

The binary has a probe that makes one HTTPS request through the same outbound
client the backend uses:

```
artifact-keeper tls-probe [--ca-file PEM] [--print-body] https://HOST[:PORT]/PATH
```

It exits 0 when the server answered, 1 when the request failed (for example a
TLS handshake failure) and 2 on a usage error. Point it at a server that
accepts only X25519MLKEM768, and success means the client offered it. For
example, with OpenSSL 3.5 or later on the server side:

```
openssl s_server -www -accept 4433 -cert cert.pem -key key.pem -groups X25519MLKEM768
artifact-keeper tls-probe --ca-file ca.pem --print-body https://that-host:4433/
```

`s_server -www` answers with the groups the client offered ("Supported
groups") and the ones both sides share ("Shared groups"). CI runs exactly this
against every built UBI image, with a classical-only peer as well
(`scripts/ci/tls-pq-smoke.sh`).

## Windows (SChannel)

On Windows, native-tls uses SChannel, and the groups it offers are the
operating system's. The backend does not configure them. Whether SChannel
offers X25519MLKEM768 depends on the Windows version and its updates, and on
the TLS policy the machine has (Group Policy "SSL Curve Order", or
`Get-TlsEccCurve` / `Enable-TlsEccCurve` in PowerShell). Check with
`artifact-keeper.exe tls-probe` against a hybrid-only peer as above. Do not
assume the Windows build offers hybrid key exchange until that check passes on
the machine that runs it.

## macOS

On macOS native-tls uses Security.framework, and the groups it offers are the
operating system's. They have not been verified for this release; check with
`tls-probe` as above before relying on hybrid key exchange there.
