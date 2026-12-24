# OIDC ID token signing algorithms

An OIDC provider accepts ID tokens signed with any algorithm the backend can
verify: RS256, RS384, RS512, PS256, PS384, PS512, ES256 and ES384. The token
header names the algorithm. When the identity provider has moved to stronger
keys (RSA-3072 or larger, P-384), restrict the provider to the algorithms it
uses so a token signed any other way is refused (#6810). The setting checks
only the algorithm name, not the key size: with `["PS384"]`, a token signed by
a 2048-bit RSA key in the JWKS is still accepted.

## Configure it

On a provider created through the admin API or the web UI, set
`allowed_signing_algs` in its `attribute_mapping`:

```
PUT /api/v1/admin/sso/oidc/{id}
{"attribute_mapping": {"allowed_signing_algs": ["PS384", "ES384"]}}
```

`null` removes the restriction. For the provider managed by `OIDC_*`
environment variables:

```
OIDC_ALLOWED_SIGNING_ALGS=PS384,ES384
```

The names are the JOSE names above, case-sensitive. An unknown name, an empty
list, a duplicate or anything other than a list of strings is refused with
`400` when the provider is saved. An invalid `OIDC_ALLOWED_SIGNING_ALGS` stops
the boot, so a typo never leaves the provider unrestricted. Only an empty or
blank value counts as unset, a value made only of separators (`,`) is an empty
list and stops the boot too. Unsetting the variable removes the restriction
it set. A list the variable never set, one an admin set through the API, stays
across boots. Once the variable has set the key, the environment owns it:
unsetting the variable removes the value even if an admin edited it through
the API in between.

## What is checked

Before the signature is verified:

1. The algorithm in the token header must be in the list. This runs before the
   JWKS is fetched. A header algorithm the backend does not know at all, such
   as `ES512` or `none`, is refused the same way.
2. The key is selected by the header's `kid`, or among the RSA and EC keys
   without one. Among those, a key published with the header's `alg` is
   preferred over the first one. When the selected key has an `alg` in the
   JWKS, it must be the header's algorithm. A key's `alg` can only refuse a
   token, it never adds an algorithm to the list.

The signature is then verified with the header's algorithm, as before.

A refusal answers `401` and writes a `LOGIN_FAILED` audit row with
`details.provider = "oidc"`, `details.provider_id` and `details.reason` `signing_alg_not_allowed` (1)
or `signing_key_alg_mismatch` (2). The server log names the provider id and
the algorithm, never the token.

Without `allowed_signing_algs` nothing changes. EdDSA and ML-DSA are not
supported yet. Artifact Keeper's own session tokens (HS256) are not affected.
