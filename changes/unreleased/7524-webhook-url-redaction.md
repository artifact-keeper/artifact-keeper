---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [webhooks, api]
action_required: false
---
- **Only administrators read a webhook's full target URL** (#7524, GHSA-99gw-c2g9-gvm3). `GET /api/v1/webhooks` and `GET /api/v1/webhooks/{id}` return the scheme, host and port to every other caller, with the rest masked (`https://hooks.example.com/***`), because a receiver's URL often carries its credentials. Custom header values were already masked the same way. The deliveries list no longer shows the URL inside the error text of a delivery that got no response.

  Upgrade note: a script that reads `url` from these routes needs an administrator session or a token with the `admin` scope that is not restricted to some repositories. If people without administrator rights could read a webhook whose URL contains a secret, consider replacing that secret at the receiver.
