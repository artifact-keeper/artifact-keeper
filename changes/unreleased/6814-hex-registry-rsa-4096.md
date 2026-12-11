---
section: Security
issues: [#6814]
risk: low
migration: none
affects: [hex]
action_required: false
---
- **New Hex registry signing keys are RSA-4096 instead of RSA-2048** (#6814). A hosted Hex repository signs its registry resources with a key it creates itself, and that key is now 4096 bits, above the RSA-3072 floor for signatures. `mix` verifies any RSA size, and the signature stays RSA SHA-512.

  Existing keys keep signing. To replace an RSA-2048 key, revoke it (`POST /api/v1/signing/keys/{id}/revoke`): the revoke now creates the RSA-4096 replacement in the same request, so no registry read has to generate one. Clients pin the repository key, so each client then runs `mix hex.repo add <name> <url> --public-key <file>` again with the key from `/hex/<repo>/public_key`.
