---
section: Security
issues: [#6813]
risk: behavior-change
migration: none
affects: [alpine]
action_required: false
---
- **Alpine indexes are signed with RSA SHA-256 instead of SHA-1** (#6813). Hosted and Virtual Alpine repositories signed `APKINDEX.tar.gz` with RSA PKCS#1 v1.5 over SHA-1 (a `.SIGN.RSA.` entry). The signature is now SHA-256 under a `.SIGN.RSA256.` entry, which apk-tools verifies since 2.7.0 (Alpine 3.6). The key and its `/etc/apk/keys/artifact-keeper.rsa.pub` filename stay the same, so clients need no change, and a Remote still serves the upstream index byte for byte.

  Upgrade note: apk-tools before 2.7.0 (Alpine 3.5 and older, end of life since 2018) does not read the new entry and reports the index as untrusted.
