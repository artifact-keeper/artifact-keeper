---
section: Fixed
issues: [#7428]
risk: behavior-change
migration: none
affects: [api]
action_required: false
---
- **Deleting a signing key that is still in use answers `409 Conflict` and says what uses it, instead of a generic 500** (#7428). `DELETE /api/v1/signing/keys/{id}` let the foreign key violation through as `DATABASE_ERROR`, so a client could not tell a key in use from a server fault. The refusal now names the reference: a repository signing config, or the successor of a rotated key. The key is kept, as before.

  Deleting an id that does not exist now answers `404`, as the API already documented. It used to answer `200` with `"deleted": true`.
