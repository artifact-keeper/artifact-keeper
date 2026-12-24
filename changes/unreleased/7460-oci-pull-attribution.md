---
section: Fixed
issues: [#7460]
---
- **Authenticated `docker pull`s are recorded against the user or service account that pulled, not as anonymous** (#7460). `/v2` checks the credential inside the handler rather than in the auth middleware, so the download record of every OCI manifest pull carried no user, on hosted, Remote and Virtual repositories alike, and the admin downloads listing (`GET /api/v1/admin/downloads`, Downloads in the web UI) showed every pull as anonymous. A manifest pull now records the principal of the credential it was served with: a password or API token over Basic, a token from `/v2/token`, or an API token as a Bearer. The anonymous pull token is still recorded without a user. Image scans pull with the scanner's token, so their pulls now show under `_ak_scanner` instead of anonymous. Contributed by @nicola-preda.
