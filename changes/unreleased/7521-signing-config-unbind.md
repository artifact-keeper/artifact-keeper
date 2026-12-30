---
section: Fixed
issues: [#7521]
risk: behavior-change
migration: none
affects: [api, web-ui]
action_required: false
---
- **A repository's signing key can be unbound** (#7521). `POST /api/v1/signing/repositories/{id}/config` kept the stored key when `signing_key_id` was `null`, so a key could be swapped but never removed, and a bound key could only go with its repository. `null` now unbinds it and leaves the other settings, an absent field still keeps it. The web UI already sends `null` when "None" is picked, which now takes effect. A key of a repository that is being deleted is refused with 409.

  Upgrade note: a client that sends `"signing_key_id": null` to mean "leave it as it is" now unbinds the key. Leave the field out instead.
