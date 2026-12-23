---
section: Security
issues: [#7452]
risk: behavior-change
migration: none
affects: [docker, conan, maven, npm, pypi, cargo, go, conda_native, sso, ldap, tokens, api]
action_required: true
---
- **A password on the package and registry routes now meets the same sign-in policy as the web login** (#7452, GHSA-jfxh-j4rh-4crg, GHSA-fgc8-hm6g-q68p). HTTP Basic passwords on the format routes, `GET /v2/token`, Conan `users/authenticate`, the OCI registry's direct Basic and `docker login` probe, the conda path token and the base64 Bearer form used by npm, cargo and Go clients were refused only for accounts with TOTP enrolled. They are now also refused when the TOTP enforcement policy requires the account to enrol, when local login is disabled because SSO is configured (the verified-admin break-glass is kept), and when the account must change its password (expired under `password_expiry_days`, or forced by an administrator). The answer is the same 401 as a wrong password. A web session of an account that must change its password is refused the same way on those routes and gets no registry or Conan token, and the management API routes that allow anonymous reads (repositories, artifacts, packages, search, tree, builds, groups, formats, repository deletions) now answer that session, and that password, with 428, as the other management routes already did. On those routes an API token, or a JWT exchanged from one, keeps working; `/api/v1/auth/logout` and `/api/v1/system/quota` stay open, and `/api/v1/system/config` is answered as for an anonymous caller. With guest access off, such an account's password now reaches that 428 and `POST /api/v1/users/me/password` instead of a 401.
  Action: package clients and CI jobs that sign in with a password for such an account must use an API token as the password instead, which the package routes keep accepting. Sign in on the web UI once to change an expired or forced password, or to enrol TOTP, before minting the token.
