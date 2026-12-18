# Expired SSO exchange code cleanup

An SSO login completes with a single-use exchange code that the web UI or CLI
redeems at `POST /api/v1/auth/sso/exchange` within 60 seconds. Redeeming a code
removes it; a code that was never redeemed (the browser was closed after the
identity provider redirected back, a CLI login was aborted) used to stay in
`sso_exchange_codes` (#6658).

| Variable | Default | Meaning |
|---|---|---|
| `SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS` | `60` | How often expired exchange codes are deleted (at least 10 seconds). `0` turns the pass off; a value that is not a number keeps the default. |

With the default, an unredeemed code is gone within about two minutes of being
issued. Expired codes can no longer be redeemed, so the pass only removes rows
that are already useless. It runs on one replica at a time (scheduler lease
`sso_exchange_code_cleanup`) and deletes in batches of 5000 rows, oldest
first, one short statement each. A pass that deletes anything logs one
`Removed expired SSO exchange codes` line with the count.

Leave it on. With `0`, codes from abandoned logins are never removed and stay
in the database until the pass is re-enabled or they are deleted by hand;
startup logs a warning when the pass is off.
