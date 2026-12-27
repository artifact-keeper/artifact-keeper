---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [web-ui, api]
action_required: true
---
- **`docker-compose.yml` runs the backend with `ENVIRONMENT=production` unless you choose otherwise** (#7524, GHSA-r287-7f6f-qxxf). A plain `docker compose up` used to select `development`, which never marks session cookies `Secure`, even over HTTPS, and accepts credentialed cross-origin requests from localhost and every private IP address. `.env.example` had the same value and changes with it. Installs made with `scripts/install.sh` already used `production`. Signing in over plain HTTP, such as `http://localhost:30080`, keeps working: cookies are `Secure` only when the request arrived over HTTPS. The compose file now also passes `AK_ENFORCE_HTTPS` through, for a TLS proxy in front of Caddy.

  Without the compose file nothing changes: the backend's own default is still `development`, so set `ENVIRONMENT=production` there yourself.

  Upgrade note: an existing `.env` that says `ENVIRONMENT=development`, for example one copied from `.env.example`, still selects it, so change it to `production`. If you run a separate frontend dev server against the compose stack, set `ENVIRONMENT=development` yourself. In `production`, cross-origin requests are allowed only from the origins in `CORS_ORIGINS`, and without credentials. Check that value before you upgrade: `*`, or an entry that is not a valid header value, had no effect in `development` and stops the backend from starting in `production`. List the origins instead. After signing in over HTTPS, a browser may refuse a plain HTTP sign-in on the same host name until you sign out over HTTPS or clear the cookies.
