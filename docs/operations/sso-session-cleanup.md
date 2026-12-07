# Expired SSO session cleanup

Starting an OIDC or SAML login (`GET /api/v1/auth/sso/oidc/{id}/login`,
`GET /api/v1/auth/sso/saml/{id}/login`) stores the flow's login state in
`sso_sessions`; the callback that completes the login removes it. A login that
is started but never completed (the tab is closed, the identity provider
fails, a crawler follows the link) used to leave its row behind for good, and
the login URLs need no authentication (#6657).

| Variable | Default | Meaning |
|---|---|---|
| `SSO_SESSION_CLEANUP_INTERVAL_SECS` | `600` | How often expired login sessions are deleted (at least 10 seconds). `0` turns the pass off; a value that is not a number keeps the default. |

A session expires 10 minutes after it is created and can no longer complete a
login after that, so the pass only removes rows that are already useless. It
runs on one replica at a time (scheduler lease `sso_session_cleanup`) and
deletes in batches of 5000 rows, one short statement each. A pass that deletes
anything logs one `Removed expired SSO login sessions` line with the count.
