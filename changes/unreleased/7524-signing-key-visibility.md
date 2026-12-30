---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [api, cli, tokens]
action_required: true
---
- **Signing keys of a private repository are no longer shown to users who cannot see it** (#7524, GHSA-5m8f-263c-p5mr). `GET /api/v1/signing/keys` listed every signing key of the instance to any signed-in user or API token, with the key's name, the name and e-mail address in it and the id of its repository. The routes for one key, its public key and its trust attestation, and `GET /signing/repositories/{id}/public-key`, answered for any id. A key is now shown to those who can see the repository it belongs to or signs for, and to administrators, whose API token needs the `admin` scope and no repository restriction. For anyone else it answers like a key that does not exist, and `total` counts only the keys listed. A key that belongs to no repository and signs for none is shown to those administrators only. This includes a shared key after its rotation: only they can still read the old key by its id. A token restricted to some repositories lists the keys of those only; keys of other public repositories are still served by id and with `?repository_id=`. **If a job lists all keys with an administrator's API token, give that token the `admin` scope and no repository restriction:** with any other token it now gets a shorter list, still with status 200. Private keys were never exposed. The key downloads that package clients use, such as `gpg-key.asc` and `repomd.xml.key`, have not changed.
