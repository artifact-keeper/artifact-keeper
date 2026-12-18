# Signing out and session access tokens

A login (password, LDAP, SSO, device authorization) returns a token pair: a
short-lived access token (`JWT_ACCESS_TOKEN_EXPIRY_MINUTES`, default 30) and a
refresh token (`JWT_REFRESH_TOKEN_EXPIRY_DAYS`, default 7). Both carry the
session's identifier (its refresh-token family).

## What ends a session

| Event | Refresh token | Access token |
|---|---|---|
| `POST /api/v1/auth/logout` | refused at once | refused (see below) |
| Refresh-token replay detected (a consumed refresh token presented again) | every token of the session refused | refused (see below) |
| Password change, admin password reset, forced password change | every session of the user refused | every session refused within 5 s on every replica |
| Admin deactivation or deletion | every session refused | refused on the next request |
| TOTP enable or disable | every session refused | every other session refused; the session that made the change keeps its access token until it expires |

Logout accepts the refresh token in the body or the `ak_refresh_token`
cookie, or no refresh token at all: the access token that authenticates the
request identifies the session. Logout clears the browser's session cookies,
and it ends only that session: the user's other logins keep working.

API tokens (`POST /api/v1/auth/tokens`) are not sessions and are not affected
by logout; revoke them explicitly.

## Signing out of the OIDC provider

Logout ends the Artifact Keeper session only. With an OIDC provider whose own
session stays open, the next "Sign in with SSO" signs the same user straight
back in. Since 1.13.0 ([#6505]) an OIDC provider can opt in to OpenID Connect
RP-Initiated Logout 1.0, so that signing out also ends the session at the
provider.

Set it per provider in `attribute_mapping` (no migration, off by default):

| Key | Meaning |
|---|---|
| `rp_initiated_logout` | `true` turns it on. Must be a boolean. |
| `post_logout_redirect_uri` | Optional. Where the provider sends the browser after signing out. Register it at the provider. Must be an absolute `http` or `https` URL with a host, without credentials or fragment (`400` otherwise). |

How it works:

1. A browser sign-in through such a provider keeps the verified id_token in
   the `ak_oidc_logout_hint` cookie: `HttpOnly`, `SameSite=Strict`, `Secure`
   on https, and `Path=/api/v1/auth/logout`, so no script reads it and only
   the logout request carries it. An id_token over 3800 bytes is not kept
   (browsers drop cookies over 4 KiB), and that session's logout stays local.
2. Every other completed browser sign-in removes the cookie: password, LDAP,
   SAML, an OIDC provider without the setting, TOTP verify and TOTP
   enrollment. A token refresh keeps it.
3. `POST /api/v1/auth/logout` ends the local session as before, removes the
   cookie, and returns
   `{"end_session_url": "<end_session_endpoint>?client_id=...&id_token_hint=...&post_logout_redirect_uri=..."}`
   when the browser sent the cookie, its `iss` and `aud` name an enabled OIDC
   provider with `rp_initiated_logout`, and that provider's discovery document
   has an `end_session_endpoint`. When a session is presented, the hint must
   also be that user's own (same provider, `sub` equal to the user's external
   id). With no session (the access token already expired) the hint alone
   decides, so an idle user's logout still reaches the provider. Otherwise the
   body is `{}`. The web UI sends the browser to `end_session_url` after its
   local clean-up.

`post_logout_redirect_uri` is never read from the request. At logout it is
sent only when its origin is this instance's external URL, the origin of the
provider's `redirect_uri`, or a `CORS_ORIGINS` entry; otherwise it is left
out (logged at WARN) and the provider shows its own signed-out page. The
`end_session_endpoint` must be https, or http only when the issuer is http.
A discovery failure is logged and never fails the logout.

Limits:

- **OIDC users who enrolled Artifact Keeper TOTP get a local logout only.**
  Their OIDC callback stops at the TOTP challenge, which sets no cookie before
  the second factor ([#5484](two-factor-and-passwords.md)), and TOTP verify
  removes any hint. Their provider session stays open after logout. Tracked in
  [#6744]. This concerns only providers with `rp_initiated_logout` and users
  who added Artifact Keeper TOTP on top of the provider's own MFA (non-local
  providers are exempt from enforced TOTP).
- CLI and bearer-only logouts never reach the provider (no cookie).
- SAML Single Logout is not supported.

[#6505]: https://github.com/artifact-keeper/artifact-keeper/issues/6505
[#6744]: https://github.com/artifact-keeper/artifact-keeper/issues/6744

## Cross-replica bound

After a logout or a replay detection, the session's access token is refused
at once on the replica that handled it. Every other replica caches a "still
signed in" verdict per session for `SESSION_REVOCATION_CACHE_TTL_SECS`
seconds and refuses the token at the latest when that verdict expires.

| Setting | Default | Range | Effect |
|---|---|---|---|
| `SESSION_REVOCATION_CACHE_TTL_SECS` | `5` | `0` to `300` (larger values are clamped) | How long a replica trusts its cached verdict. `0` disables the cache. |

The trade-off: each cache miss costs one primary-key lookup in
`session_family_revocations`, so at most one lookup per session per TTL per
replica. A smaller TTL shortens the window in which another replica still
accepts a signed-out access token; a larger one saves lookups.

Revocations are kept until every token of the session has expired (refresh
lifetime plus an hour), then pruned by the hourly refresh-token janitor.

## Rolling upgrades

Migration 294 adds the `session_family_revocations` table. Replicas still on
1.11.x neither write nor read it: a logout they handle revokes the refresh
token only, as before, until the upgrade completes.
