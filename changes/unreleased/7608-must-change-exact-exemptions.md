---
section: Security
issues: [#7608]
risk: low
migration: none
affects: [api]
action_required: false
---
- **An account that must change its password can only change its own** (#7608, GHSA-2h7w-h3r4-4x9h). While an account is flagged to change its password (a forced change, an admin reset or an expired password), the API answers 428 except on the routes needed to recover. Those routes were recognised by how the path ends, so some other routes also let a flagged account through. Now the only routes left open are `GET /api/v1/auth/me`, logout, `POST /api/v1/users/me/password` and `POST /api/v1/users/{id}/password` for the caller's own id. If the flag cannot be read from the database, the request is answered 503 (retry) instead of being let through.
