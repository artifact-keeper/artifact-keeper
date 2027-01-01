# Two-factor authentication and password-only sign-in

`POST /api/v1/auth/login` checks two policies after a correct password: the
TOTP gate (an account that enrolled TOTP, or one the TOTP enforcement policy
requires to enrol, gets a TOTP step) and the SSO-only local-login policy (while
an SSO provider is enabled, a non-admin local account must use SSO; the
verified-admin break-glass is kept). Since 1.12.0 ([#5484]) every other
password-based sign-in applies the same policies, or refuses when it cannot
run the TOTP step.

| Surface | Account with TOTP enrolled | Policy requires enrolment | Local account while SSO is enabled |
|---|---|---|---|
| `POST /api/v1/auth/login` | TOTP challenge | enrolment ticket | refused (admin break-glass kept) |
| HTTP Basic `user:password` on `/api/v1` (and base64 `user:password` as a Bearer) | `401` | `401` | `401` (admin break-glass kept) |
| `POST /api/v1/auth/sso/ldap/{id}/login` | TOTP challenge | n/a (applies to local accounts) | n/a |
| OIDC callback and SAML ACS | TOTP challenge through the exchange code | n/a | n/a |
| Format and registry routes: Basic password, base64 Bearer password, LDAP Basic passthrough, direct OCI Basic | `401` | unchanged | unchanged |
| `POST /v2/token` (Docker) | `401` (unchanged) | unchanged | unchanged |

A refused password gets the same `401` as a wrong one. The server logs the
reason at INFO under the `security` target and counts it as
`ak_auth_failures_total{surface="basic",reason="scope"}`.

## Automation for these accounts

Use an API token. On `/api/v1` send it as `Authorization: Bearer <token>`. On
the format and registry routes it also works as the Basic password
(`user:<api_token>`), for example in `.netrc`, `pip.conf`, `.npmrc` or
`docker login -p`.

## The built-in `admin`: initial setup and later password changes

Until the built-in `admin` replaces the password it was created with, the
instance is locked: almost every request gets `403 SETUP_REQUIRED`, also after
a restart. This applies to a generated password, to `INITIAL_ADMIN_PASSWORD`
and, outside demo mode, to an `ADMIN_PASSWORD` that is a well-known default such
as `admin1234`. If `$STORAGE_PATH/admin.password` gets lost in the meantime, a
restart generates a new password and writes it there, unless
`INITIAL_ADMIN_PASSWORD` is set: that password stays valid, and it is never
written to the file.

Any later password change that `admin` has to make, because another
administrator reset the password or forced a change, or because it expired, is
enforced at that account's own sign-in, as for every other user: its session
gets `428` until the password is changed. Nobody else is affected, and a
restart neither locks the instance nor touches the password ([#7430]).

### When the password of `admin` is lost

Another administrator can reset it. If there is none, start the initial setup
again. This locks the instance until the password is changed.

1. In the database:

   ```sql
   UPDATE users SET must_change_password = true, setup_pending = true WHERE username = 'admin';
   ```

2. Delete `$STORAGE_PATH/admin.password` if it exists, and unset
   `INITIAL_ADMIN_PASSWORD`, `INITIAL_ADMIN_PASSWORD_FILE` and
   `SKIP_ADMIN_PROVISIONING` for the next start. With any of these in place no
   password is generated.
3. Restart the backend, sign in as `admin` with the password it wrote to
   `$STORAGE_PATH/admin.password`, and change it.

This needs an active account; add `is_active = true` to the statement if
`admin` was deactivated.

## The TOTP challenge

The challenge has the same shape everywhere:

```json
{ "access_token": "", "refresh_token": "", "totp_required": true, "totp_token": "<single-use>" }
```

Redeem `totp_token` with a code at `POST /api/v1/auth/totp/verify`. That call
issues the session. No session cookies are set before it.

For OIDC and SAML, the IdP completion redirects to `/callback?code=…` as
before, but sets no session cookies. `POST /api/v1/auth/sso/exchange` with that
code returns the challenge above instead of tokens. The web UI must send the
user to its TOTP step when `totp_required` is `true`.

An OIDC sign-in that stops at this challenge also leaves no RP-initiated
logout hint, so signing out ends only the Artifact Keeper session for an OIDC
user who enrolled Artifact Keeper TOTP. See
[session-sign-out.md](session-sign-out.md#signing-out-of-the-oidc-provider).

## Turning two-factor authentication off

`POST /api/v1/auth/totp/disable` takes the account password and a current code.
An account without a local password (SSO) sends the code alone ([#7669]). Backup
codes are not accepted here.

A user who has neither the authenticator nor a backup code needs an
administrator: `POST /api/v1/users/{id}/totp/reset` removes the secret and the
backup codes and ends the user's sessions. It needs the administrator's own
sign-in session (an API token is refused), does not work on the administrator's
own account, and is recorded in the audit log as `TOTP_DISABLED` with
`by_admin: true`. Under an enforcement policy that covers the account, the user
has to enrol again at the next sign-in.

[#5484]: https://github.com/artifact-keeper/artifact-keeper/issues/5484
[#7430]: https://github.com/artifact-keeper/artifact-keeper/issues/7430
[#7669]: https://github.com/artifact-keeper/artifact-keeper/issues/7669
